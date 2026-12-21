package netstack2

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/fosrl/newt/logger"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// ---------------------------------------------------------------------------
// HTTPTarget
// ---------------------------------------------------------------------------

// HTTPTarget describes a single downstream HTTP or HTTPS service that the
// proxy should forward requests to.
type HTTPTarget struct {
	DestAddr string `json:"destAddr"` // IP address or hostname of the downstream service
	DestPort uint16 `json:"destPort"` // TCP port of the downstream service
	Scheme   string `json:"scheme"`   // When true the outbound leg uses HTTPS
}

// ---------------------------------------------------------------------------
// HTTPHandler
// ---------------------------------------------------------------------------

// HTTPHandler intercepts TCP connections from the netstack forwarder on ports
// 80 and 443 and services them as HTTP or HTTPS, reverse-proxying each request
// to downstream targets specified by the matching SubnetRule.
//
// HTTP and raw TCP are fully separate: a connection is only routed here when
// its SubnetRule has Protocol set ("http" or "https"). All other connections
// on those ports fall through to the normal raw-TCP path.
//
// Incoming TLS termination (Protocol == "https") is performed per-connection
// using the certificate and key stored in the rule, so different subnet rules
// can present different certificates without sharing any state.
//
// Outbound connections to downstream targets honour HTTPTarget.UseHTTPS
// independently of the incoming protocol.
type HTTPHandler struct {
	stack         *stack.Stack
	proxyHandler  *ProxyHandler
	requestLogger *HTTPRequestLogger

	listener *chanListener
	server   *http.Server

	// proxyCache holds pre-built *httputil.ReverseProxy values keyed by the
	// canonical target URL string ("scheme://host:port"). Building a proxy is
	// cheap, but reusing one preserves the underlying http.Transport connection
	// pool, which matters for throughput.
	proxyCache sync.Map // map[string]*httputil.ReverseProxy

	// tlsCache holds pre-parsed *tls.Config values keyed by the concatenation
	// of the PEM certificate and key. Parsing a keypair is relatively expensive
	// and the same cert is likely reused across many connections.
	tlsCache sync.Map // map[string]*tls.Config

	// fallbackTLSOnce/fallbackTLSCfg hold a lazily-generated self-signed
	// certificate used when a rule's configured cert/key fails to parse, so
	// that a misconfigured rule degrades to a browser cert warning instead of
	// silently dropping every connection.
	fallbackTLSOnce sync.Once
	fallbackTLSCfg  *tls.Config

	// identities maps client tunnel IPs to the user or machine behind them,
	// used to set Remote-* headers on proxied requests.
	identities clientIdentityStore
}

// ---------------------------------------------------------------------------
// chanListener – net.Listener backed by a channel
// ---------------------------------------------------------------------------

// chanListener implements net.Listener by receiving net.Conn values over a
// buffered channel. This lets the netstack TCP forwarder hand off connections
// directly to a running http.Server without any real OS socket.
type chanListener struct {
	connCh chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newChanListener() *chanListener {
	return &chanListener{
		connCh: make(chan net.Conn, 128),
		closed: make(chan struct{}),
	}
}

// Accept blocks until a connection is available or the listener is closed.
func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case conn, ok := <-l.connCh:
		if !ok {
			return nil, net.ErrClosed
		}
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// Close shuts down the listener; subsequent Accept calls return net.ErrClosed.
func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

// Addr returns a placeholder address (the listener has no real OS socket).
func (l *chanListener) Addr() net.Addr {
	return &net.TCPAddr{}
}

// send delivers conn to the listener. Returns false if the listener is already
// closed, in which case the caller is responsible for closing conn.
func (l *chanListener) send(conn net.Conn) bool {
	select {
	case l.connCh <- conn:
		return true
	case <-l.closed:
		return false
	}
}

// ---------------------------------------------------------------------------
// httpConnCtx – conn wrapper that carries a SubnetRule through the listener
// ---------------------------------------------------------------------------

// httpConnCtx wraps a net.Conn so the matching SubnetRule and TLS state can
// be passed through the chanListener into the http.Server's ConnContext
// callback, making them available to request handlers via the request context.
type httpConnCtx struct {
	net.Conn
	rule  *SubnetRule
	isTLS bool // true when the conn was wrapped with tls.Server
}

// connCtxKey is the unexported context key used to store a *SubnetRule on the
// per-connection context created by http.Server.ConnContext.
type connCtxKey struct{}

// connTLSKey is the unexported context key used to store the isTLS flag on
// the per-connection context created by http.Server.ConnContext.
type connTLSKey struct{}

// ---------------------------------------------------------------------------
// Constructor and lifecycle
// ---------------------------------------------------------------------------

// NewHTTPHandler creates an HTTPHandler attached to the given stack and
// ProxyHandler. Call Start to begin serving connections.
func NewHTTPHandler(s *stack.Stack, ph *ProxyHandler) *HTTPHandler {
	return &HTTPHandler{
		stack:        s,
		proxyHandler: ph,
	}
}

// ReplaceClientIdentities replaces the full set of known client identities.
func (h *HTTPHandler) ReplaceClientIdentities(ids []ClientIdentity) {
	h.identities.replace(ids)
}

// AddClientIdentities adds or overwrites the given client identities.
func (h *HTTPHandler) AddClientIdentities(ids []ClientIdentity) {
	h.identities.upsert(ids)
}

// SetRequestLogger attaches an HTTPRequestLogger so that every proxied request
// is recorded and periodically shipped to the server.
func (h *HTTPHandler) SetRequestLogger(rl *HTTPRequestLogger) {
	h.requestLogger = rl
}

// Start launches the internal http.Server that services connections delivered
// via HandleConn. The server runs for the lifetime of the HTTPHandler; call
// Close to stop it.
func (h *HTTPHandler) Start() error {
	h.listener = newChanListener()

	h.server = &http.Server{
		Handler: http.HandlerFunc(h.handleRequest),
		// ConnContext runs once per accepted connection and attaches the
		// SubnetRule carried by httpConnCtx to the connection's context so
		// that handleRequest can retrieve it without any global state.
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if cc, ok := c.(*httpConnCtx); ok {
				ctx = context.WithValue(ctx, connCtxKey{}, cc.rule)
				ctx = context.WithValue(ctx, connTLSKey{}, cc.isTLS)
			}
			return ctx
		},
	}

	go func() {
		if err := h.server.Serve(h.listener); err != nil && err != http.ErrServerClosed {
			logger.Error("HTTP handler: server exited unexpectedly: %v", err)
		}
	}()

	logger.Debug("HTTP handler: ready — routing determined per SubnetRule on ports 80/443")
	return nil
}

// HandleConn accepts a TCP connection from the netstack forwarder together
// with the SubnetRule that matched it. The HTTP handler takes full ownership
// of the connection's lifecycle; the caller must NOT close conn after this call.
//
// When rule.Protocol is "https", TLS termination is performed on conn using
// the certificate and key stored in rule.TLSCert and rule.TLSKey before the
// connection is passed to the HTTP server. The HTTP server itself is always
// plain-HTTP; TLS is fully unwrapped at this layer.
func (h *HTTPHandler) HandleConn(conn net.Conn, rule *SubnetRule) {
	var effectiveConn net.Conn = conn

	if rule.Protocol == "https" {
		// Only perform TLS termination for connections arriving on port 443.
		// Connections on port 80 are passed through as plain HTTP so that
		// handleRequest can issue the HTTP→HTTPS redirect.
		doTLS := false
		if tcpAddr, ok := conn.LocalAddr().(*net.TCPAddr); ok {
			doTLS = tcpAddr.Port == 443
		}
		if doTLS {
			tlsCfg, err := h.getTLSConfig(rule)
			if err != nil {
				logger.Error("HTTP handler: cannot build TLS config for connection from %s: %v",
					conn.RemoteAddr(), err)
				conn.Close()
				return
			}
			// tls.Server wraps the raw conn; the TLS handshake is deferred until
			// the first Read, which the http.Server will trigger naturally.
			effectiveConn = tls.Server(conn, tlsCfg)
		}
	}

	wrapped := &httpConnCtx{Conn: effectiveConn, rule: rule, isTLS: effectiveConn != conn}
	if !h.listener.send(wrapped) {
		// Listener is already closed — clean up the orphaned connection.
		effectiveConn.Close()
	}
}

// Close gracefully shuts down the HTTP server and the underlying channel
// listener, causing the goroutine started in Start to exit.
func (h *HTTPHandler) Close() error {
	if h.server != nil {
		if err := h.server.Close(); err != nil {
			return err
		}
	}
	if h.listener != nil {
		h.listener.Close()
	}
	return nil
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

// getTLSConfig returns a *tls.Config for the cert/key pair in rule, using a
// cache to avoid re-parsing the same keypair on every connection.
// The cache key is the concatenation of the PEM cert and key strings, so
// different rules that happen to share the same material hit the same entry.
func (h *HTTPHandler) getTLSConfig(rule *SubnetRule) (*tls.Config, error) {
	cacheKey := rule.TLSCert + "|" + rule.TLSKey
	if v, ok := h.tlsCache.Load(cacheKey); ok {
		return v.(*tls.Config), nil
	}

	cert, err := tls.X509KeyPair([]byte(rule.TLSCert), []byte(rule.TLSKey))
	if err != nil {
		// A misconfigured rule (bad/missing PEM data) must not take the whole
		// connection down: fall back to a self-signed cert so the handshake
		// still completes and the request reaches handleRequest, which routes
		// independently of the cert. Clients will see a cert warning instead
		// of a silent connection reset.
		logger.Warn("HTTP handler: falling back to self-signed cert for rule (invalid configured keypair): %v", err)
		return h.getFallbackTLSConfig(), nil
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
	}
	// LoadOrStore is safe under concurrent calls: if two goroutines race here
	// both will produce a valid config; the loser's work is discarded.
	actual, _ := h.tlsCache.LoadOrStore(cacheKey, cfg)
	return actual.(*tls.Config), nil
}

// getFallbackTLSConfig returns a *tls.Config backed by a self-signed
// certificate, generated once and reused for the lifetime of the handler.
func (h *HTTPHandler) getFallbackTLSConfig() *tls.Config {
	h.fallbackTLSOnce.Do(func() {
		cert, err := generateSelfSignedCert()
		if err != nil {
			// Generation of an in-memory self-signed cert has no external
			// dependencies and should never fail; if it somehow does, there
			// is no sensible fallback left, so surface it loudly.
			logger.Error("HTTP handler: failed to generate fallback self-signed cert: %v", err)
			return
		}
		h.fallbackTLSCfg = &tls.Config{Certificates: []tls.Certificate{cert}}
	})
	return h.fallbackTLSCfg
}

// generateSelfSignedCert creates a fresh, in-memory self-signed TLS
// certificate/key pair valid for one year, used as a fallback when a rule's
// configured certificate cannot be parsed.
func generateSelfSignedCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to generate private key: %w", err)
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to generate serial number: %w", err)
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject:      pkix.Name{CommonName: "newt-fallback"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to create certificate: %w", err)
	}

	return tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  priv,
	}, nil
}

// getProxy returns a cached *httputil.ReverseProxy for the given target,
// creating one on first use. Reusing the proxy preserves its http.Transport
// connection pool, avoiding repeated TCP/TLS handshakes to the downstream.
func (h *HTTPHandler) getProxy(target HTTPTarget) *httputil.ReverseProxy {
	scheme := target.Scheme
	cacheKey := fmt.Sprintf("%s://%s:%d", scheme, target.DestAddr, target.DestPort)

	if v, ok := h.proxyCache.Load(cacheKey); ok {
		return v.(*httputil.ReverseProxy)
	}

	targetURL := &url.URL{
		Scheme: scheme,
		Host:   net.JoinHostPort(target.DestAddr, strconv.Itoa(int(target.DestPort))),
	}
	var transport http.RoundTripper = http.DefaultTransport
	if target.Scheme == "https" {
		// Allow self-signed certificates on downstream HTTPS targets.
		transport = &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, //nolint:gosec // downstream self-signed certs are a supported configuration
			},
		}
	}

	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(targetURL)
			if host := pr.In.Host; host != "" {
				pr.Out.Host = host
			}
			// SetXForwarded sets X-Forwarded-For from the inbound request's
			// RemoteAddr (the WireGuard/netstack client address), along with
			// X-Forwarded-Host and X-Forwarded-Proto. Using Rewrite instead of
			// Director means the proxy does not append its own automatic
			// X-Forwarded-For entry, so the header is set exactly once.
			pr.SetXForwarded()

			// SetXForwarded derives X-Forwarded-Proto from pr.In.TLS,
			// which is nil because httpConnCtx wraps *tls.Conn behind
			// net.Conn. Override using the context flag set by ConnContext.
			if isTLS, _ := pr.In.Context().Value(connTLSKey{}).(bool); isTLS {
				pr.Out.Header.Set("X-Forwarded-Proto", "https")
			}

			h.identities.setRemoteHeaders(pr.Out.Header, pr.In.RemoteAddr)
		},
		Transport: transport,
	}

	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		logger.Error("HTTP handler: upstream error (%s %s -> %s): %v",
			r.Method, r.URL.RequestURI(), cacheKey, err)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
	}

	actual, _ := h.proxyCache.LoadOrStore(cacheKey, proxy)
	return actual.(*httputil.ReverseProxy)
}

// statusCapture wraps an http.ResponseWriter and records the HTTP status code
// written by the upstream handler. If WriteHeader is never called the status
// defaults to 200 (http.StatusOK), matching net/http semantics.
type statusCapture struct {
	http.ResponseWriter
	status int
}

func (sc *statusCapture) WriteHeader(code int) {
	sc.status = code
	sc.ResponseWriter.WriteHeader(code)
}

func (sc *statusCapture) Unwrap() http.ResponseWriter {
	return sc.ResponseWriter
}

func (sc *statusCapture) Flush() {
	if flusher, ok := sc.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (sc *statusCapture) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := sc.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("underlying response writer does not support hijacking")
	}
	return hijacker.Hijack()
}

// handleRequest is the http.Handler entry point. It retrieves the SubnetRule
// attached to the connection by ConnContext, selects the first configured
// downstream target, and forwards the request via the cached ReverseProxy.
//
// TODO: add host/path-based routing across multiple HTTPTargets once the
// configuration model evolves beyond a single target per rule.
func (h *HTTPHandler) handleRequest(w http.ResponseWriter, r *http.Request) {
	rule, _ := r.Context().Value(connCtxKey{}).(*SubnetRule)
	if rule == nil || len(rule.HTTPTargets) == 0 {
		logger.Error("HTTP handler: no downstream targets for request %s %s", r.Method, r.URL.RequestURI())
		http.Error(w, "no targets configured", http.StatusBadGateway)
		return
	}

	// If the rule is HTTPS but the incoming request arrived over plain HTTP
	// (port 80), redirect to HTTPS. We use the isTLS flag stored on the
	// connection context rather than r.TLS, because Go's http.Server calls
	// ConnectionState() before the TLS handshake completes, so r.TLS.Version
	// is 0 even for genuine TLS connections at that point.
	isTLS, _ := r.Context().Value(connTLSKey{}).(bool)
	if rule.Protocol == "https" && !isTLS {
		host := r.Host
		if host == "" {
			host = r.URL.Host
		}
		httpsURL := "https://" + host + r.RequestURI
		logger.Info("HTTP handler: redirecting %s %s -> %s (TLS cert present)", r.Method, r.URL.RequestURI(), httpsURL)
		http.Redirect(w, r, httpsURL, http.StatusPermanentRedirect)
		return
	}

	target := rule.HTTPTargets[0]
	scheme := target.Scheme
	logger.Info("HTTP handler: %s %s -> %s://%s:%d",
		r.Method, r.URL.RequestURI(), scheme, target.DestAddr, target.DestPort)

	timestamp := time.Now()
	sc := &statusCapture{ResponseWriter: w, status: http.StatusOK}

	h.getProxy(target).ServeHTTP(sc, r)

	if h.requestLogger != nil && rule.ResourceId != 0 {
		h.requestLogger.LogRequest(HTTPRequestLog{
			ResourceID: rule.ResourceId,
			Timestamp:  timestamp,
			Method:     r.Method,
			Scheme:     rule.Protocol,
			Host:       r.Host,
			Path:       r.URL.Path,
			RawQuery:   r.URL.RawQuery,
			UserAgent:  r.UserAgent(),
			SourceAddr: r.RemoteAddr,
			TLS:        rule.Protocol == "https",
		})
	}
}
