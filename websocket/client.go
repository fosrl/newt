package websocket

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/fosrl/newt/logger"
	"github.com/gorilla/websocket"

	"context"

	"github.com/fosrl/newt/internal/telemetry"
	"go.opentelemetry.io/otel"
)

// writeDeadline bounds how long a websocket write may block before it is
// treated as a failure. Without this, a write to a TCP connection whose
// underlying network interface has disappeared (e.g. laptop sleep/resume,
// Wi-Fi roam) can sit buffered in the kernel for minutes without erroring.
// This matters even with the read-deadline/pong machinery below: if the
// WriteJSON call in sendPing blocks, execution never reaches the
// WriteControl ping that would otherwise trigger that read-side detection.
const writeDeadline = 10 * time.Second

type Client struct {
	conn              *websocket.Conn
	config            *Config
	baseURL           string
	handlers          map[string]MessageHandler
	done              chan struct{}
	handlersMux       sync.RWMutex
	reconnectInterval time.Duration
	isConnected       bool
	reconnectMux      sync.RWMutex
	pingInterval      time.Duration
	pongWait          time.Duration // read deadline window; if no pong/message arrives within it, the connection is considered dead
	onConnect         func() error
	onTokenUpdate     func(token string)
	writeMux          sync.Mutex
	clientType        string // Type of client (e.g., "newt", "olm")
	configFilePath    string // Optional override for the config file path
	tlsConfig         TLSConfig
	metricsCtxMu      sync.RWMutex
	metricsCtx        context.Context
	configNeedsSave   bool // Flag to track if config needs to be saved
	serverVersion     string
	configVersion     int64 // Latest config version received from server
	configVersionMux  sync.RWMutex
	configStale       atomic.Bool // A received config message couldn't be applied; pings ask for a sync until cleared
	processingMessage   bool           // Flag to track if a message is currently being processed
	processingMux       sync.RWMutex   // Protects processingMessage
	processingWg        sync.WaitGroup // WaitGroup to wait for message processing to complete
	justProvisioned     bool           // Set to true when provisionIfNeeded exchanges a key for permanent credentials
	consecutiveFailures atomic.Int32   // Counts consecutive connection failures for log suppression
}

type ClientOption func(*Client)

type MessageHandler func(message WSMessage)

// TLSConfig holds TLS configuration options
type TLSConfig struct {
	// New separate certificate support
	ClientCertFile string
	ClientKeyFile  string
	CAFiles        []string

	// Existing PKCS12 support (deprecated)
	PKCS12File string
}

// WithBaseURL sets the base URL for the client
func WithBaseURL(url string) ClientOption {
	return func(c *Client) {
		c.baseURL = url
	}
}

// WithTLSConfig sets the TLS configuration for the client
func WithConfigFile(path string) ClientOption {
	return func(c *Client) {
		c.configFilePath = path
	}
}

func WithTLSConfig(config TLSConfig) ClientOption {
	return func(c *Client) {
		c.tlsConfig = config
		// For backward compatibility, also set the legacy field
		if config.PKCS12File != "" {
			c.config.TlsClientCert = config.PKCS12File
		}
	}
}

func (c *Client) OnConnect(callback func() error) {
	c.onConnect = callback
}

func (c *Client) OnTokenUpdate(callback func(token string)) {
	c.onTokenUpdate = callback
}

// WasJustProvisioned reports whether the client exchanged a provisioning key
// for permanent credentials during the most recent connection attempt. It
// consumes the flag – subsequent calls return false until provisioning occurs
// again (which, in practice, never happens once credentials are persisted).
func (c *Client) WasJustProvisioned() bool {
	v := c.justProvisioned
	c.justProvisioned = false
	return v
}

func (c *Client) metricsContext() context.Context {
	c.metricsCtxMu.RLock()
	defer c.metricsCtxMu.RUnlock()
	if c.metricsCtx != nil {
		return c.metricsCtx
	}
	return context.Background()
}

func (c *Client) setMetricsContext(ctx context.Context) {
	c.metricsCtxMu.Lock()
	c.metricsCtx = ctx
	c.metricsCtxMu.Unlock()
}

// MetricsContext exposes the context used for telemetry emission when a connection is active.
func (c *Client) MetricsContext() context.Context {
	return c.metricsContext()
}

// NewClient creates a new websocket client
func NewClient(clientType string, ID, secret string, endpoint string, pingInterval time.Duration, opts ...ClientOption) (*Client, error) {
	config := &Config{
		ID:       ID,
		Secret:   secret,
		Endpoint: endpoint,
	}

	// Read deadline window: must exceed pingInterval so a healthy connection
	// (which gets a pong/message at least every pingInterval) is never torn
	// down, but a dead/half-open one is detected within ~2 ping cycles.
	pongWait := pingInterval * 2
	if pongWait < 20*time.Second {
		pongWait = 20 * time.Second
	}

	client := &Client{
		config:            config,
		baseURL:           endpoint, // default value
		handlers:          make(map[string]MessageHandler),
		done:              make(chan struct{}),
		reconnectInterval: 3 * time.Second,
		isConnected:       false,
		pingInterval:      pingInterval,
		pongWait:          pongWait,
		clientType:        clientType,
	}

	// Apply options before loading config
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		opt(client)
	}

	// Load existing config if available
	if err := client.loadConfig(); err != nil {
		return nil, fmt.Errorf("failed to load config: %w", err)
	}

	return client, nil
}

func (c *Client) GetConfig() *Config {
	return c.config
}

// GetConfigFilePath returns the resolved path to the config file used by this client.
func (c *Client) GetConfigFilePath() string {
	return getConfigPath(c.clientType, c.configFilePath)
}

func (c *Client) GetServerVersion() string {
	return c.serverVersion
}

// GetConfigVersion returns the latest config version received from server
func (c *Client) GetConfigVersion() int64 {
	c.configVersionMux.RLock()
	defer c.configVersionMux.RUnlock()
	return c.configVersion
}

// setConfigVersion updates the config version
func (c *Client) setConfigVersion(version int64) {
	c.configVersionMux.Lock()
	defer c.configVersionMux.Unlock()
	c.configVersion = version
}

// MarkConfigStale records that a config message was received but not applied.
// The version it carried is already stored, so until ClearConfigStale pings report
// a version the server can't match, which makes it send a full sync.
func (c *Client) MarkConfigStale() {
	c.configStale.Store(true)
}

// ClearConfigStale ends the forced sync once a sync has been applied.
func (c *Client) ClearConfigStale() {
	c.configStale.Store(false)
}

// pingConfigVersion is the config version to report in a ping.
func (c *Client) pingConfigVersion() int64 {
	if c.configStale.Load() {
		return -1
	}
	return c.GetConfigVersion()
}

// Connect establishes the WebSocket connection
func (c *Client) Connect() error {
	go c.connectWithRetry()
	return nil
}

// Close closes the WebSocket connection gracefully
func (c *Client) Close() error {
	// Signal shutdown to all goroutines first
	select {
	case <-c.done:
		// Already closed
		return nil
	default:
		close(c.done)
	}

	// Set connection status to false
	c.setConnected(false)
	telemetry.SetWSConnectionState(false)

	// Close the WebSocket connection gracefully
	if c.conn != nil {
		// Send close message
		c.writeMux.Lock()
		c.conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
		c.writeMux.Unlock()

		// Close the connection
		return c.conn.Close()
	}

	return nil
}

// SendMessage sends a message through the WebSocket connection
func (c *Client) SendMessage(messageType string, data interface{}) error {
	if c.conn == nil {
		return fmt.Errorf("not connected")
	}

	msg := WSMessage{
		Type: messageType,
		Data: data,
	}

	logger.Debug("Sending message: %s, data: %+v", messageType, data)

	c.writeMux.Lock()
	defer c.writeMux.Unlock()
	if err := c.conn.SetWriteDeadline(time.Now().Add(writeDeadline)); err != nil {
		return err
	}
	if err := c.conn.WriteJSON(msg); err != nil {
		return err
	}
	telemetry.IncWSMessage(c.metricsContext(), "out", "text")
	return nil
}

// SendMessage sends a message through the WebSocket connection
func (c *Client) SendMessageNoLog(messageType string, data interface{}) error {
	if c.conn == nil {
		return fmt.Errorf("not connected")
	}

	msg := WSMessage{
		Type: messageType,
		Data: data,
	}

	c.writeMux.Lock()
	defer c.writeMux.Unlock()
	if err := c.conn.SetWriteDeadline(time.Now().Add(writeDeadline)); err != nil {
		return err
	}
	if err := c.conn.WriteJSON(msg); err != nil {
		return err
	}
	telemetry.IncWSMessage(c.metricsContext(), "out", "text")
	return nil
}

func (c *Client) SendMessageInterval(messageType string, data interface{}, interval time.Duration) (stop func()) {
	stopChan := make(chan struct{})
	go func() {
		count := 0
		maxAttempts := 16

		c.reconnectMux.RLock()
		connected := c.isConnected
		c.reconnectMux.RUnlock()
		err := c.SendMessage(messageType, data) // Send immediately
		if err != nil {
			logger.Error("Failed to send initial message: %v", err)
		} else if connected {
			count++
		}

		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if count >= maxAttempts {
					logger.Info("SendMessageInterval timed out after %d attempts for message type: %s", maxAttempts, messageType)
					return
				}
				c.reconnectMux.RLock()
				connected = c.isConnected
				c.reconnectMux.RUnlock()
				err = c.SendMessage(messageType, data)
				if err != nil {
					logger.Error("Failed to send message: %v", err)
				} else if connected {
					count++
				}
			case <-stopChan:
				return
			}
		}
	}()
	return func() {
		close(stopChan)
	}
}

// RegisterHandler registers a handler for a specific message type
func (c *Client) RegisterHandler(messageType string, handler MessageHandler) {
	c.handlersMux.Lock()
	defer c.handlersMux.Unlock()
	c.handlers[messageType] = handler
}

func (c *Client) getToken() (string, error) {
	// Parse the base URL to ensure we have the correct hostname
	baseURL, err := url.Parse(c.baseURL)
	if err != nil {
		return "", fmt.Errorf("failed to parse base URL: %w", err)
	}

	// Ensure we have the base URL without trailing slashes
	baseEndpoint := strings.TrimRight(baseURL.String(), "/")

	var tlsConfig *tls.Config = nil

	// Use new TLS configuration method
	if c.tlsConfig.ClientCertFile != "" || c.tlsConfig.ClientKeyFile != "" || len(c.tlsConfig.CAFiles) > 0 || c.tlsConfig.PKCS12File != "" {
		tlsConfig, err = c.setupTLS()
		if err != nil {
			return "", fmt.Errorf("failed to setup TLS configuration: %w", err)
		}
	}

	// Check for environment variable to skip TLS verification
	if os.Getenv("SKIP_TLS_VERIFY") == "true" {
		if tlsConfig == nil {
			tlsConfig = &tls.Config{}
		}
		tlsConfig.InsecureSkipVerify = true
		logger.Debug("TLS certificate verification disabled via SKIP_TLS_VERIFY environment variable")
	}

	var tokenData map[string]interface{}

	// Get a new token
	if c.clientType == "newt" {
		tokenData = map[string]interface{}{
			"newtId": c.config.ID,
			"secret": c.config.Secret,
		}
	} else if c.clientType == "olm" {
		tokenData = map[string]interface{}{
			"olmId":  c.config.ID,
			"secret": c.config.Secret,
		}
	}
	jsonData, err := json.Marshal(tokenData)

	if err != nil {
		return "", fmt.Errorf("failed to marshal token request data: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Create a new request
	req, err := http.NewRequestWithContext(
		ctx,
		"POST",
		baseEndpoint+"/api/v1/auth/"+c.clientType+"/get-token",
		bytes.NewBuffer(jsonData),
	)
	if err != nil {
		return "", fmt.Errorf("failed to create request: %w", err)
	}

	// Set headers
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", "x-csrf-protection")

	// Make the request
	client := &http.Client{}
	if tlsConfig != nil {
		client.Transport = &http.Transport{
			TLSClientConfig: tlsConfig,
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		telemetry.IncConnAttempt(ctx, "auth", "failure")
		telemetry.IncConnError(ctx, "auth", classifyConnError(err))
		return "", fmt.Errorf("failed to request new token: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	logger.Debug("Token response body: %s", string(body))

	if resp.StatusCode != http.StatusOK {
		logger.Debug("Failed to get token with status code: %d", resp.StatusCode)
		telemetry.IncConnAttempt(ctx, "auth", "failure")
		etype := "io_error"
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			etype = "auth_failed"
		}
		telemetry.IncConnError(ctx, "auth", etype)
		// Reconnect reason mapping for auth failures
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			telemetry.IncReconnect(ctx, c.config.ID, "client", telemetry.ReasonAuthError)
		}
		return "", fmt.Errorf("failed to get token with status code: %d, body: %s", resp.StatusCode, string(body))
	}

	var tokenResp TokenResponse
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		logger.Error("Failed to decode token response.")
		return "", fmt.Errorf("failed to decode token response: %w", err)
	}

	if !tokenResp.Success {
		return "", fmt.Errorf("failed to get token: %s", tokenResp.Message)
	}

	if tokenResp.Data.Token == "" {
		return "", fmt.Errorf("received empty token from server")
	}

	// print server version
	logger.Info("Server version: %s", tokenResp.Data.ServerVersion)

	c.serverVersion = tokenResp.Data.ServerVersion

	logger.Debug("Received token: %s", tokenResp.Data.Token)
	telemetry.IncConnAttempt(ctx, "auth", "success")

	return tokenResp.Data.Token, nil
}

// classifyConnError maps to fixed, low-cardinality error_type values.
// Allowed enum: dial_timeout, tls_handshake, auth_failed, io_error
func classifyConnError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "tls") || strings.Contains(msg, "certificate"):
		return "tls_handshake"
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "i/o timeout") || strings.Contains(msg, "deadline exceeded"):
		return "dial_timeout"
	case strings.Contains(msg, "unauthorized") || strings.Contains(msg, "forbidden"):
		return "auth_failed"
	default:
		// Group remaining network/socket errors as io_error to avoid label explosion
		return "io_error"
	}
}

func classifyWSDisconnect(err error) (result, reason string) {
	if err == nil {
		return "success", "normal"
	}
	if websocket.IsCloseError(err, websocket.CloseNormalClosure) {
		return "success", "normal"
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return "error", "timeout"
	}
	if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
		return "error", "unexpected_close"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "eof"):
		return "error", "eof"
	case strings.Contains(msg, "reset"):
		return "error", "connection_reset"
	default:
		return "error", "read_error"
	}
}

// consecutiveFailureThreshold is the number of consecutive failures before
// connection errors are promoted from Debug to Error. This suppresses the noisy
// transient errors that occur during routine server updates while still surfacing
// genuine connectivity problems.
const consecutiveFailureThreshold = 3

func (c *Client) connectWithRetry() {
	for {
		select {
		case <-c.done:
			return
		default:
			err := c.establishConnection()
			if err != nil {
				n := c.consecutiveFailures.Add(1)
				if n >= consecutiveFailureThreshold {
					logger.Error("Failed to connect: %v. Retrying in %v...", err, c.reconnectInterval)
				} else {
					logger.Debug("Failed to connect (attempt %d): %v. Retrying in %v...", n, err, c.reconnectInterval)
				}
				time.Sleep(c.reconnectInterval)
				continue
			}
			c.consecutiveFailures.Store(0)
			return
		}
	}
}

func (c *Client) establishConnection() error {
	ctx := context.Background()

	// Exchange provisioning key for permanent credentials if needed.
	if err := c.provisionIfNeeded(); err != nil {
		return fmt.Errorf("failed to provision newt credentials: %w", err)
	}

	// Get token for authentication
	token, err := c.getToken()
	if err != nil {
		telemetry.IncConnAttempt(ctx, "websocket", "failure")
		telemetry.IncConnError(ctx, "websocket", classifyConnError(err))
		return fmt.Errorf("failed to get token: %w", err)
	}

	if c.onTokenUpdate != nil {
		c.onTokenUpdate(token)
	}

	// Parse the base URL to determine protocol and hostname
	baseURL, err := url.Parse(c.baseURL)
	if err != nil {
		return fmt.Errorf("failed to parse base URL: %w", err)
	}

	// Determine WebSocket protocol based on HTTP protocol
	wsProtocol := "wss"
	if baseURL.Scheme == "http" {
		wsProtocol = "ws"
	}

	// Create WebSocket URL
	wsURL := fmt.Sprintf("%s://%s/api/v1/ws", wsProtocol, baseURL.Host)
	u, err := url.Parse(wsURL)
	if err != nil {
		return fmt.Errorf("failed to parse WebSocket URL: %w", err)
	}

	// Add token to query parameters
	q := u.Query()
	q.Set("token", token)
	q.Set("clientType", c.clientType)
	u.RawQuery = q.Encode()

	// Connect to WebSocket (optional span)
	tr := otel.Tracer("newt")
	ctx, span := tr.Start(ctx, "ws.connect")
	defer span.End()

	start := time.Now()
	dialer := websocket.DefaultDialer

	// Use new TLS configuration method
	if c.tlsConfig.ClientCertFile != "" || c.tlsConfig.ClientKeyFile != "" || len(c.tlsConfig.CAFiles) > 0 || c.tlsConfig.PKCS12File != "" {
		logger.Info("Setting up TLS configuration for WebSocket connection")
		tlsConfig, err := c.setupTLS()
		if err != nil {
			return fmt.Errorf("failed to setup TLS configuration: %w", err)
		}
		dialer.TLSClientConfig = tlsConfig
	}

	// Check for environment variable to skip TLS verification for WebSocket connection
	if os.Getenv("SKIP_TLS_VERIFY") == "true" {
		if dialer.TLSClientConfig == nil {
			dialer.TLSClientConfig = &tls.Config{}
		}
		dialer.TLSClientConfig.InsecureSkipVerify = true
		logger.Debug("WebSocket TLS certificate verification disabled via SKIP_TLS_VERIFY environment variable")
	}

	conn, _, err := dialer.DialContext(ctx, u.String(), nil)
	lat := time.Since(start).Seconds()
	if err != nil {
		telemetry.IncConnAttempt(ctx, "websocket", "failure")
		etype := classifyConnError(err)
		telemetry.IncConnError(ctx, "websocket", etype)
		telemetry.ObserveWSConnectLatency(ctx, lat, "failure", etype)
		// Map handshake-related errors to reconnect reasons where appropriate
		if etype == "tls_handshake" {
			telemetry.IncReconnect(ctx, c.config.ID, "client", telemetry.ReasonHandshakeError)
		} else if etype == "dial_timeout" {
			telemetry.IncReconnect(ctx, c.config.ID, "client", telemetry.ReasonTimeout)
		} else {
			telemetry.IncReconnect(ctx, c.config.ID, "client", telemetry.ReasonError)
		}
		telemetry.IncWSReconnect(ctx, etype)
		return fmt.Errorf("failed to connect to WebSocket: %w", err)
	}

	telemetry.IncConnAttempt(ctx, "websocket", "success")
	telemetry.ObserveWSConnectLatency(ctx, lat, "success", "")
	c.conn = conn
	c.setConnected(true)
	telemetry.SetWSConnectionState(true)
	c.setMetricsContext(ctx)
	sessionStart := time.Now()

	// Per-connection lifecycle channel. The read pump closes it when this
	// connection ends so the matching ping monitor stops (avoids leaking a
	// ping-monitor goroutine on every reconnect).
	connClosed := make(chan struct{})

	// Arm a read deadline and refresh it whenever a pong arrives. Combined with
	// the protocol-level pings sent by the ping monitor, this detects a dead or
	// half-open connection (e.g. a cloud load balancer keeping the socket open
	// after the backend API server died/restarted) instead of blocking on
	// ReadMessage forever — which previously required restarting newt by hand.
	_ = c.conn.SetReadDeadline(time.Now().Add(c.pongWait))
	c.conn.SetPongHandler(func(appData string) error {
		_ = c.conn.SetReadDeadline(time.Now().Add(c.pongWait))
		telemetry.IncWSMessage(c.metricsContext(), "in", "pong")
		return nil
	})

	// Start the ping monitor
	go c.pingMonitor(connClosed)
	// Start the read pump with disconnect detection
	go c.readPumpWithDisconnectDetection(sessionStart, connClosed)

	if c.onConnect != nil {
		err := c.saveConfig()
		if err != nil {
			logger.Error("Failed to save config: %v", err)
		}
		if err := c.onConnect(); err != nil {
			logger.Error("OnConnect callback failed: %v", err)
		}
	}

	return nil
}

// setupTLS configures TLS based on the TLS configuration
func (c *Client) setupTLS() (*tls.Config, error) {
	tlsConfig := &tls.Config{}

	// Handle new separate certificate configuration
	if c.tlsConfig.ClientCertFile != "" && c.tlsConfig.ClientKeyFile != "" {
		logger.Info("Loading separate certificate files for mTLS")
		logger.Debug("Client cert: %s", c.tlsConfig.ClientCertFile)
		logger.Debug("Client key: %s", c.tlsConfig.ClientKeyFile)

		// Load client certificate and key
		cert, err := tls.LoadX509KeyPair(c.tlsConfig.ClientCertFile, c.tlsConfig.ClientKeyFile)
		if err != nil {
			return nil, fmt.Errorf("failed to load client certificate pair: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}

		// Load CA certificates for remote validation if specified
		if len(c.tlsConfig.CAFiles) > 0 {
			caCertPool, err := loadCAFiles(c.tlsConfig.CAFiles)
			if err != nil {
				return nil, err
			}
			tlsConfig.RootCAs = caCertPool
		}

		return tlsConfig, nil
	}

	// Fallback to existing PKCS12 implementation for backward compatibility
	if c.tlsConfig.PKCS12File != "" {
		logger.Info("Loading PKCS12 certificate for mTLS (deprecated)")
		return c.setupPKCS12TLS()
	}

	// Legacy fallback using config.TlsClientCert
	if c.config.TlsClientCert != "" {
		logger.Info("Loading legacy PKCS12 certificate for mTLS (deprecated)")
		return loadClientCertificate(c.config.TlsClientCert)
	}

	// A private CA can also be given without a client certificate
	if len(c.tlsConfig.CAFiles) > 0 {
		caCertPool, err := loadCAFiles(c.tlsConfig.CAFiles)
		if err != nil {
			return nil, err
		}
		tlsConfig.RootCAs = caCertPool
		return tlsConfig, nil
	}

	return nil, nil
}

// loadCAFiles reads PEM or DER CA certificates into a new pool
func loadCAFiles(caFiles []string) (*x509.CertPool, error) {
	logger.Debug("Loading CA certificates: %v", caFiles)
	caCertPool := x509.NewCertPool()
	for _, caFile := range caFiles {
		caCert, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read CA file %s: %w", caFile, err)
		}

		// Try to parse as PEM first, then DER
		if !caCertPool.AppendCertsFromPEM(caCert) {
			// If PEM parsing failed, try DER
			cert, err := x509.ParseCertificate(caCert)
			if err != nil {
				return nil, fmt.Errorf("failed to parse CA certificate from %s: %w", caFile, err)
			}
			caCertPool.AddCert(cert)
		}
	}
	return caCertPool, nil
}

// setupPKCS12TLS loads TLS configuration from PKCS12 file
func (c *Client) setupPKCS12TLS() (*tls.Config, error) {
	return loadClientCertificate(c.tlsConfig.PKCS12File)
}

// pingMonitor sends pings at a short interval and triggers reconnect on failure
func (c *Client) sendPing() {
	if c.conn == nil {
		return
	}

	// Skip ping if a message is currently being processed
	c.processingMux.RLock()
	isProcessing := c.processingMessage
	c.processingMux.RUnlock()
	if isProcessing {
		logger.Debug("Skipping ping, message is being processed")
		return
	}

	configVersion := c.pingConfigVersion()

	pingMsg := WSMessage{
		Type:          "newt/ping",
		Data:          map[string]interface{}{},
		ConfigVersion: configVersion,
	}

	c.writeMux.Lock()
	if c.conn == nil {
		c.writeMux.Unlock()
		return
	}
	err := c.conn.SetWriteDeadline(time.Now().Add(writeDeadline))
	if err == nil {
		err = c.conn.WriteJSON(pingMsg)
	}
	if err == nil {
		telemetry.IncWSMessage(c.metricsContext(), "out", "ping")
		// Protocol-level ping: a standards-compliant server replies with a PONG,
		// which refreshes the read deadline. This is what lets us notice a
		// half-open connection where writes still succeed (buffered) but the
		// peer is gone.
		_ = c.conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(writeDeadline))
	}
	c.writeMux.Unlock()

	if err != nil {
		// Check if we're shutting down before logging error
		select {
		case <-c.done:
			// Expected during shutdown
			return
		default:
			logger.Error("Ping failed: %v", err)
			telemetry.IncWSKeepaliveFailure(c.metricsContext(), "ping_write")
			telemetry.IncWSReconnect(c.metricsContext(), "ping_write")
			// Close the connection and let the read pump trigger a single
			// reconnect (avoids racing two reconnects from here and the pump).
			c.writeMux.Lock()
			if c.conn != nil {
				_ = c.conn.Close()
			}
			c.writeMux.Unlock()
			return
		}
	}
}

func (c *Client) pingMonitor(connClosed <-chan struct{}) {
	// Send an immediate ping as soon as we connect
	c.sendPing()

	ticker := time.NewTicker(c.pingInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.done:
			return
		case <-connClosed:
			// This connection ended; stop pinging it. A new monitor is started
			// for the next connection by establishConnection.
			return
		case <-ticker.C:
			c.sendPing()
		}
	}
}

// readPumpWithDisconnectDetection reads messages and triggers reconnect on error
func (c *Client) readPumpWithDisconnectDetection(started time.Time, connClosed chan struct{}) {
	ctx := c.metricsContext()
	disconnectReason := "shutdown"
	disconnectResult := "success"

	defer func() {
		// Signal the ping monitor for this connection to stop.
		close(connClosed)
		if c.conn != nil {
			c.conn.Close()
		}
		if !started.IsZero() {
			telemetry.ObserveWSSessionDuration(ctx, time.Since(started).Seconds(), disconnectResult)
		}
		telemetry.IncWSDisconnect(ctx, disconnectReason, disconnectResult)
		// Only attempt reconnect if we're not shutting down
		select {
		case <-c.done:
			// Shutting down, don't reconnect
			return
		default:
			telemetry.IncWSReconnect(ctx, disconnectReason)
			c.reconnect()
		}
	}()

	for {
		select {
		case <-c.done:
			disconnectReason = "shutdown"
			disconnectResult = "success"
			return
		default:
			msgType, p, err := c.conn.ReadMessage()
			if err == nil {
				// Any inbound traffic means the peer is alive — extend the
				// read deadline (also covers servers that answer the app-level
				// "newt/ping" with a message rather than a protocol pong).
				_ = c.conn.SetReadDeadline(time.Now().Add(c.pongWait))
				if msgType == websocket.BinaryMessage {
					telemetry.IncWSMessage(c.metricsContext(), "in", "binary")
				} else {
					telemetry.IncWSMessage(c.metricsContext(), "in", "text")
				}
			}
			if err != nil {
				// Check if we're shutting down before logging error
				select {
				case <-c.done:
					// Expected during shutdown, don't log as error
					logger.Debug("WebSocket connection closed during shutdown")
					disconnectReason = "shutdown"
					disconnectResult = "success"
					return
				default:
					// Unexpected error during normal operation
					disconnectResult, disconnectReason = classifyWSDisconnect(err)
					if disconnectResult == "error" {
						if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure, websocket.CloseNormalClosure) {
							logger.Error("WebSocket read error: %v", err)
						} else {
							logger.Debug("WebSocket connection closed: %v", err)
						}
					}
					return // triggers reconnect via defer
				}
			}

			// Update config version from incoming message
			var data []byte
			if msgType == websocket.BinaryMessage {
				gr, err := gzip.NewReader(bytes.NewReader(p))
				if err != nil {
					logger.Error("WebSocket failed to create gzip reader: %v", err)
					continue
				}
				data, err = io.ReadAll(gr)
				gr.Close()
				if err != nil {
					logger.Error("WebSocket failed to decompress message: %v", err)
					continue
				}
			} else {
				data = p
			}

			var msg WSMessage
			if err = json.Unmarshal(data, &msg); err != nil {
				logger.Error("WebSocket failed to parse message: %v", err)
				continue
			}

			c.setConfigVersion(msg.ConfigVersion)

			c.handlersMux.RLock()
			if handler, ok := c.handlers[msg.Type]; ok {
				// Mark that we're processing a message
				c.processingMux.Lock()
				c.processingMessage = true
				c.processingMux.Unlock()
				c.processingWg.Add(1)

				handler(msg)

				// Mark that we're done processing
				c.processingWg.Done()
				c.processingMux.Lock()
				c.processingMessage = false
				c.processingMux.Unlock()
			}
			c.handlersMux.RUnlock()
		}
	}
}

func (c *Client) reconnect() {
	c.setConnected(false)
	telemetry.SetWSConnectionState(false)
	c.writeMux.Lock()
	if c.conn != nil {
		c.conn.Close()
		c.conn = nil
	}
	c.writeMux.Unlock()

	// Only reconnect if we're not shutting down
	select {
	case <-c.done:
		return
	default:
		go c.connectWithRetry()
	}
}

func (c *Client) setConnected(status bool) {
	c.reconnectMux.Lock()
	defer c.reconnectMux.Unlock()
	c.isConnected = status
}

// LoadClientCertificate Helper method to load client certificates (PKCS12 format)
func loadClientCertificate(p12Path string) (*tls.Config, error) {
	logger.Info("Loading tls-client-cert %s", p12Path)
	// Read the PKCS12 file
	p12Data, err := os.ReadFile(p12Path)
	if err != nil {
		return nil, fmt.Errorf("failed to read PKCS12 file: %w", err)
	}

	// Parse PKCS12 with empty password for non-encrypted files
	privateKey, certificate, caCerts, err := pkcs12.DecodeChain(p12Data, "")
	if err != nil {
		return nil, fmt.Errorf("failed to decode PKCS12: %w", err)
	}

	// Create certificate
	cert := tls.Certificate{
		Certificate: [][]byte{certificate.Raw},
		PrivateKey:  privateKey,
	}

	// Optional: Add CA certificates if present
	rootCAs, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("failed to load system cert pool: %w", err)
	}
	if len(caCerts) > 0 {
		for _, caCert := range caCerts {
			rootCAs.AddCert(caCert)
		}
	}

	// Create TLS configuration
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      rootCAs,
	}, nil
}

// BuildTLSConfig creates a *tls.Config from the provided certificate files.
// Pass empty strings / nil slice for fields that are not used.
// Returns nil, nil when no TLS credentials are provided.
func BuildTLSConfig(certFile, keyFile string, caFiles []string, pkcs12File string) (*tls.Config, error) {
	c := &Client{
		tlsConfig: TLSConfig{
			ClientCertFile: certFile,
			ClientKeyFile:  keyFile,
			CAFiles:        caFiles,
			PKCS12File:     pkcs12File,
		},
		config: &Config{},
	}
	return c.setupTLS()
}
