package clients

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fosrl/newt/bind"
	newtDevice "github.com/fosrl/newt/device"
	"github.com/fosrl/newt/holepunch"
	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/nativessh"
	"github.com/fosrl/newt/netstack2"
	"github.com/fosrl/newt/network"
	"github.com/fosrl/newt/tcprelay"
	"github.com/fosrl/newt/util"
	"github.com/fosrl/newt/websocket"
	"github.com/fosrl/newt/wgtester"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/fosrl/newt/internal/telemetry"
)

type WgConfig struct {
	IpAddress string `json:"ipAddress"`
	// IPv6Address is the site's IPv6 address on the clients' tunnel, sent
	// by servers that support IPv6 over the tunnel. Optional.
	IPv6Address      string                     `json:"ipv6Address,omitempty"`
	Peers            []Peer                     `json:"peers"`
	Targets          []Target                   `json:"targets"`
	Certs            []CertData                 `json:"certs"`
	ClientIdentities []netstack2.ClientIdentity `json:"clientIdentities"`
	ChainId          string                     `json:"chainId"`
}

type Target struct {
	SourcePrefix   string                 `json:"sourcePrefix"`
	SourcePrefixes []string               `json:"sourcePrefixes"`
	DestPrefix     string                 `json:"destPrefix"`
	RewriteTo      string                 `json:"rewriteTo,omitempty"`
	DisableIcmp    bool                   `json:"disableIcmp,omitempty"`
	PortRange      []PortRange            `json:"portRange,omitempty"`
	ResourceId     int                    `json:"resourceId,omitempty"`
	Protocol       string                 `json:"protocol,omitempty"`    // for now practicably either http or https
	HTTPTargets    []netstack2.HTTPTarget `json:"httpTargets,omitempty"` // for http protocol, list of downstream services to load balance across
	TLSCert        string                 `json:"tlsCert,omitempty"`     // PEM-encoded certificate for incoming HTTPS termination
	TLSKey         string                 `json:"tlsKey,omitempty"`      // PEM-encoded private key for incoming HTTPS termination
	TLSCertID      string                 `json:"tlsCertId,omitempty"`   // references an entry in the sync message's Certs list instead of inlining TLSCert/TLSKey
}

// CertData is a single shared TLS certificate/key pair, referenced by ID from
// one or more Targets via TLSCertID. Sent once per sync message so that many
// targets backed by the same certificate (e.g. a wildcard cert) don't each
// carry a full copy of the PEM data.
type CertData struct {
	ID   string `json:"id"`
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

// CertPair holds the resolved PEM certificate/key material for a CertData entry.
type CertPair struct {
	Cert string
	Key  string
}

type PortRange struct {
	Min      uint16 `json:"min"`
	Max      uint16 `json:"max"`
	Protocol string `json:"protocol"` // "tcp" or "udp"
}

type Peer struct {
	PublicKey  string   `json:"publicKey"`
	AllowedIPs []string `json:"allowedIps"`
	Endpoint   string   `json:"endpoint"`
}

type PeerBandwidth struct {
	PublicKey string  `json:"publicKey"`
	BytesIn   float64 `json:"bytesIn"`
	BytesOut  float64 `json:"bytesOut"`
}

type PeerReading struct {
	BytesReceived    int64
	BytesTransmitted int64
	LastChecked      time.Time
}

type WireGuardService struct {
	interfaceName           string
	localEndpointInterfaces []string
	extraLocalEndpoints     []string
	direct                  directEndpoints
	mtu                     int
	client                  *websocket.Client
	config                  WgConfig
	key                     wgtypes.Key
	newtId                  string
	lastReadings            map[string]PeerReading
	mu                      sync.Mutex
	Port                    uint16
	host                    string
	serverPubKey            string
	token                   string
	stopGetConfig           func()
	pendingConfigChainId    string
	// Netstack fields
	tun    tun.Device
	tnet   *netstack2.Net
	device *device.Device
	dns    []netip.Addr
	// Callback for when netstack is ready
	onNetstackReady func(*netstack2.Net)
	// Callback for when netstack is closed
	onNetstackClose func()
	othertnet       *netstack2.Net
	// enableTCPRACK turns gVisor's RACK loss detection back on in the
	// client tunnel's netstack (--enable-tcp-rack).
	enableTCPRACK bool
	// Proxy manager for tunnel
	TunnelIP string
	// Shared bind and holepunch manager
	sharedBind         *bind.SharedBind
	holePunchManager   *holepunch.Manager
	peerPuncher        *holepunch.PeerPuncher
	useNativeInterface bool
	// SSH server running on the clients' netstack
	sshServer     *sshServerHandle
	credStore     *nativessh.CredentialStore
	sshSessionLog *nativessh.SessionLogger
	// Direct UDP relay from main tunnel to clients' WireGuard
	directRelayStop    chan struct{}
	directRelayWg      sync.WaitGroup
	netstackListener   net.PacketConn
	netstackListenerMu sync.Mutex
	wgTesterServer     *wgtester.Server

	// connection blocking: when true, all new incoming connections are dropped
	blocked atomic.Bool

	// certs resolves TLSCertID references on incoming Targets to their PEM
	// cert/key material. Replaced wholesale on every full sync.
	certs   map[string]CertPair
	certsMu sync.RWMutex
}

// generateChainId generates a random chain ID for deduplicating round-trip messages.
func generateChainId() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func NewWireGuardService(interfaceName string, port uint16, mtu int, host string, newtId string, wsClient *websocket.Client, dns string, useNativeInterface bool, localEndpointInterfaces []string, extraLocalEndpoints []string) (*WireGuardService, error) {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, fmt.Errorf("failed to generate private key: %v", err)
	}

	if port == 0 {
		// Find an available port
		portRandom, err := util.FindAvailableUDPPort(49152, 65535)
		if err != nil {
			return nil, fmt.Errorf("error finding available port: %v", err)
		}
		port = uint16(portRandom)
	}

	// Create shared UDP socket for both holepunch and WireGuard
	localAddr := &net.UDPAddr{
		Port: int(port),
		IP:   net.IPv4zero,
	}

	udpConn, err := net.ListenUDP("udp", localAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to create UDP socket: %v", err)
	}

	sharedBind, err := bind.New(udpConn)
	if err != nil {
		udpConn.Close()
		return nil, fmt.Errorf("failed to create shared bind: %v", err)
	}

	// Add a reference for the hole punch manager (creator already has one reference for WireGuard)
	sharedBind.AddRef()

	logger.Debug("Created shared UDP socket on port %d (refcount: %d)", port, sharedBind.GetRefCount())

	// Parse DNS addresses
	dnsAddrs := []netip.Addr{netip.MustParseAddr(dns)}

	service := &WireGuardService{
		interfaceName:           interfaceName,
		localEndpointInterfaces: localEndpointInterfaces,
		extraLocalEndpoints:     extraLocalEndpoints,
		mtu:                     mtu,
		client:                  wsClient,
		key:                     key,
		newtId:                  newtId,
		host:                    host,
		lastReadings:            make(map[string]PeerReading),
		Port:                    port,
		dns:                     dnsAddrs,
		sharedBind:              sharedBind,
		useNativeInterface:      useNativeInterface,
	}

	// Create the holepunch manager
	service.holePunchManager = holepunch.NewManager(sharedBind, newtId, "newt", key.PublicKey().String(), nil)
	service.peerPuncher = holepunch.NewPeerPuncher(sharedBind)

	// Register websocket handlers
	wsClient.RegisterHandler("newt/wg/receive-config", service.handleConfig)
	wsClient.RegisterHandler("newt/wg/peer/add", service.handleAddPeer)
	wsClient.RegisterHandler("newt/wg/peer/remove", service.handleRemovePeer)
	wsClient.RegisterHandler("newt/wg/peer/update", service.handleUpdatePeer)
	wsClient.RegisterHandler("newt/wg/peer/punch", service.handlePunchPeer)
	wsClient.RegisterHandler("newt/wg/targets/add", service.handleAddTarget)
	wsClient.RegisterHandler("newt/wg/targets/remove", service.handleRemoveTarget)
	wsClient.RegisterHandler("newt/wg/targets/update", service.handleUpdateTarget)
	wsClient.RegisterHandler("newt/certs/add", service.handleAddCerts)
	wsClient.RegisterHandler("newt/certs/remove", service.handleRemoveCerts)
	wsClient.RegisterHandler("newt/wg/client-identities/add", service.handleAddClientIdentities)

	return service, nil
}

// SetTCPRelay sets whether hole punches go over TCP when the network blocks UDP.
func (s *WireGuardService) SetTCPRelay(enabled bool) {
	s.holePunchManager.SetTCPRelay(enabled, tcprelay.Dialer{})
}

// SetCredentialStore sets the in-memory SSH credential store used by the
// native SSH server. It must be called before the netstack is configured
// (i.e. before the first newt/wg/receive-config message is processed).
func (s *WireGuardService) SetCredentialStore(store *nativessh.CredentialStore) {
	s.credStore = store
}

// SetSessionLogger sets the logger that records sessions and commands on the
// native SSH server. Like SetCredentialStore it must be called before the
// netstack is configured. The caller owns the logger and closes it.
func (s *WireGuardService) SetSessionLogger(l *nativessh.SessionLogger) {
	s.sshSessionLog = l
}

// ReportRTT allows reporting native RTTs to telemetry, rate-limited externally.
func (s *WireGuardService) ReportRTT(seconds float64) {
	if s.serverPubKey == "" {
		return
	}
	telemetry.ObserveTunnelLatency(context.Background(), s.serverPubKey, "wireguard", seconds)
}

func (s *WireGuardService) SetOthertnet(tnet *netstack2.Net) {
	s.othertnet = tnet
}

// SetEnableTCPRACK sets whether the client tunnel's netstack keeps gVisor's
// RACK loss detection on. Like SetCredentialStore it must be called before
// the netstack is configured.
func (s *WireGuardService) SetEnableTCPRACK(enable bool) {
	s.enableTCPRACK = enable
}

func (s *WireGuardService) Close() {
	s.stopDirectEndpoints()

	if s.stopGetConfig != nil {
		s.stopGetConfig()
		s.stopGetConfig = nil
	}

	// Stop SSH server before tearing down the netstack
	if s.sshServer != nil {
		s.sshServer.stop()
		s.sshServer = nil
	}

	// Flush access logs before tearing down the tunnel
	if s.tnet != nil {
		if ph := s.tnet.GetProxyHandler(); ph != nil {
			if al := ph.GetAccessLogger(); al != nil {
				al.Close()
			}
		}
	}

	// Stop the direct UDP relay first
	s.StopDirectUDPRelay()

	// Stop hole punch manager
	if s.holePunchManager != nil {
		s.holePunchManager.Stop()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Close WireGuard device first - this will call sharedBind.Close() which releases WireGuard's reference
	if s.device != nil {
		s.device.Close()
		s.device = nil
	}

	// Clear references but don't manually close since device.Close() already did it
	if s.tnet != nil {
		s.tnet = nil
	}
	if s.tun != nil {
		s.tun = nil // Don't call tun.Close() here since device.Close() already closed it
	}

	// Release the hole punch reference to the shared bind
	if s.sharedBind != nil {
		// Release hole punch reference (WireGuard already released its reference via device.Close())
		logger.Debug("Releasing shared bind (refcount before release: %d)", s.sharedBind.GetRefCount())
		s.sharedBind.Release()
		s.sharedBind = nil
		logger.Info("Released shared UDP bind")
	}

	if s.wgTesterServer != nil {
		s.wgTesterServer.Stop()
		s.wgTesterServer = nil
	}
}

func (s *WireGuardService) SetToken(token string) {
	s.token = token
	if s.holePunchManager != nil {
		s.holePunchManager.SetToken(token)
	}
}

// GetNetstackNet returns the netstack network interface for use by other components
func (s *WireGuardService) GetNetstackNet() *netstack2.Net {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tnet
}

// IsReady returns true if the WireGuard service is ready to use
func (s *WireGuardService) IsReady() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.device != nil && s.tnet != nil
}

// GetPublicKey returns the public key of this WireGuard service
func (s *WireGuardService) GetPublicKey() wgtypes.Key {
	return s.key.PublicKey()
}

// SetBlocked enables or disables connection blocking for this WireGuard service.
// The state is persisted and applied immediately to any active proxy handler.
func (s *WireGuardService) SetBlocked(v bool) {
	s.blocked.Store(v)
	s.mu.Lock()
	tnet := s.tnet
	s.mu.Unlock()
	if tnet == nil {
		return
	}
	if ph := tnet.GetProxyHandler(); ph != nil {
		ph.SetBlocked(v)
	}
}

// SetOnNetstackReady sets a callback function to be called when the netstack interface is ready
func (s *WireGuardService) SetOnNetstackReady(callback func(*netstack2.Net)) {
	s.onNetstackReady = callback
}

func (s *WireGuardService) SetOnNetstackClose(callback func()) {
	s.onNetstackClose = callback
}

// StartHolepunch starts hole punching to a specific endpoint, which hostname
// was resolved to
func (s *WireGuardService) StartHolepunch(publicKey string, endpoint string, hostname string, relayPort uint16) {
	if s.holePunchManager == nil {
		logger.Warn("Hole punch manager not initialized")
		return
	}

	if relayPort == 0 {
		relayPort = 21820
	}

	// Convert websocket.ExitNode to holepunch.ExitNode
	hpExitNodes := []holepunch.ExitNode{
		{
			Endpoint:  endpoint,
			Hostname:  hostname,
			RelayPort: relayPort,
			PublicKey: publicKey,
		},
	}

	// Start hole punching using the manager
	if err := s.holePunchManager.StartMultipleExitNodes(hpExitNodes); err != nil {
		logger.Warn("Failed to start hole punch: %v", err)
	}

	logger.Debug("Starting hole punch to %s with public key: %s", endpoint, publicKey)
}

// StartDirectUDPRelay starts a direct UDP relay from the main tunnel netstack to the clients' WireGuard.
// This bypasses the proxy by listening on the main tunnel's netstack and forwarding packets
// directly to the SharedBind that feeds the clients' WireGuard device.
// Responses are automatically routed back through the netstack by the SharedBind.
// tunnelIP is the IP address to listen on within the main tunnel's netstack.
func (s *WireGuardService) StartDirectUDPRelay(tunnelIP string) error {
	if s.othertnet == nil {
		return fmt.Errorf("main tunnel netstack (othertnet) not set")
	}
	if s.sharedBind == nil {
		return fmt.Errorf("shared bind not initialized")
	}

	// Stop any existing relay
	s.StopDirectUDPRelay()

	s.directRelayStop = make(chan struct{})

	// Parse the tunnel IP
	ip := net.ParseIP(tunnelIP)
	if ip == nil {
		return fmt.Errorf("invalid tunnel IP: %s", tunnelIP)
	}

	// Listen on the main tunnel netstack for UDP packets destined for the clients' WireGuard port
	listenAddr := &net.UDPAddr{
		IP:   ip,
		Port: int(s.Port),
	}

	// Use othertnet (main tunnel's netstack) to listen
	listener, err := s.othertnet.ListenUDP(listenAddr)
	if err != nil {
		return fmt.Errorf("failed to listen on main tunnel netstack: %v", err)
	}

	// Store the listener reference so we can close it later
	s.netstackListenerMu.Lock()
	s.netstackListener = listener
	s.netstackListenerMu.Unlock()

	// Set the netstack connection on the SharedBind so responses go back through the tunnel
	s.sharedBind.SetNetstackConn(listener)

	logger.Debug("Started direct UDP relay on %s:%d (bidirectional via SharedBind)", tunnelIP, s.Port)

	// Start the relay goroutine to read from netstack and inject into SharedBind
	s.directRelayWg.Add(1)
	go s.runDirectUDPRelay(listener)

	return nil
}

// runDirectUDPRelay handles receiving UDP packets from the main tunnel netstack
// and injecting them into the SharedBind for processing by WireGuard.
// Responses are handled automatically by SharedBind.Send() which routes them
// back through the netstack connection.
func (s *WireGuardService) runDirectUDPRelay(listener net.PacketConn) {
	defer s.directRelayWg.Done()
	// Note: Don't close listener here - it's also used by SharedBind for sending responses
	// It will be closed when the relay is stopped

	logger.Debug("Direct UDP relay started (bidirectional through SharedBind)")

	buf := make([]byte, 65535) // Max UDP packet size

	for {
		select {
		case <-s.directRelayStop:
			logger.Info("Stopping direct UDP relay")
			return
		default:
		}

		// Set a read deadline so we can check for stop signal periodically
		listener.SetReadDeadline(time.Now().Add(100 * time.Millisecond))

		n, remoteAddr, err := listener.ReadFrom(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue // Just a timeout, check for stop and try again
			}
			if s.directRelayStop != nil {
				select {
				case <-s.directRelayStop:
					return // Stopped
				default:
				}
			}
			logger.Debug("Direct UDP relay read error: %v", err)
			continue
		}

		// Get the source address
		var srcAddrPort netip.AddrPort
		if udpAddr, ok := remoteAddr.(*net.UDPAddr); ok {
			srcAddrPort = udpAddr.AddrPort()
			// Unmap IPv4-in-IPv6 addresses to ensure consistency with parsed endpoints
			if srcAddrPort.Addr().Is4In6() {
				srcAddrPort = netip.AddrPortFrom(srcAddrPort.Addr().Unmap(), srcAddrPort.Port())
			}
		} else {
			logger.Debug("Unexpected address type in relay: %T", remoteAddr)
			continue
		}

		// Inject the packet directly into the SharedBind (also tracks this endpoint as netstack-sourced)
		if err := s.sharedBind.InjectPacket(buf[:n], srcAddrPort); err != nil {
			logger.Debug("Failed to inject packet into SharedBind: %v", err)
			continue
		}

		// logger.Debug("Relayed %d bytes from %s into WireGuard", n, srcAddrPort.String())
	}
}

// StopDirectUDPRelay stops the direct UDP relay and closes the netstack listener
func (s *WireGuardService) StopDirectUDPRelay() {
	if s.directRelayStop != nil {
		close(s.directRelayStop)
		s.directRelayWg.Wait()
		s.directRelayStop = nil
	}

	// Clear the netstack connection from SharedBind so responses don't try to use it
	if s.sharedBind != nil {
		s.sharedBind.ClearNetstackConn()
	}

	// Close the netstack listener
	s.netstackListenerMu.Lock()
	if s.netstackListener != nil {
		s.netstackListener.Close()
		s.netstackListener = nil
	}
	s.netstackListenerMu.Unlock()
}

func (s *WireGuardService) LoadRemoteConfig() error {
	if s.stopGetConfig != nil {
		s.stopGetConfig()
		s.stopGetConfig = nil
	}
	chainId := generateChainId()
	s.pendingConfigChainId = chainId
	s.stopGetConfig = s.client.SendMessageInterval("newt/wg/get-config", map[string]interface{}{
		"publicKey":      s.key.PublicKey().String(),
		"port":           s.Port,
		"chainId":        chainId,
		"localEndpoints": s.takeLocalEndpoints(),
	}, 2*time.Second)

	logger.Debug("Requesting WireGuard configuration from remote server")
	go s.periodicBandwidthCheck()

	return nil
}

func (s *WireGuardService) handleConfig(msg websocket.WSMessage) {
	var config WgConfig

	logger.Debug("Received message: %v", msg)
	logger.Debug("Received WireGuard clients configuration from remote server")

	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Info("Error marshaling data: %v", err)
		return
	}

	if err := json.Unmarshal(jsonData, &config); err != nil {
		logger.Info("Error unmarshaling target data: %v", err)
		return
	}

	// Deduplicate using chainId: discard responses that don't match the
	// pending request, or that we have already processed.
	if config.ChainId != "" {
		if config.ChainId != s.pendingConfigChainId {
			logger.Debug("Discarding duplicate/stale newt/wg/get-config response (chainId=%s, expected=%s)", config.ChainId, s.pendingConfigChainId)
			return
		}
		s.pendingConfigChainId = "" // consume – further duplicates are rejected
	}

	s.config = config
	s.SetCerts(config.Certs)
	// Runs once the WireGuard device below is reading the shared socket
	defer s.watchLocalEndpoints()

	if s.stopGetConfig != nil {
		s.stopGetConfig()
		s.stopGetConfig = nil
	}

	// Ensure the WireGuard interface and peers are configured
	if err := s.ensureWireguardInterface(config); err != nil {
		logger.Error("Failed to ensure WireGuard interface: %v", err)
		logger.Error("Clients functionality will be disabled until the interface can be created")
		return
	}

	if err := s.ensureWireguardPeers(config.Peers); err != nil {
		logger.Error("Failed to ensure WireGuard peers: %v", err)
	}

	if s.tnet != nil {
		s.tnet.ReplaceClientIdentities(config.ClientIdentities)
	}

	if err := s.ensureTargets(config.Targets); err != nil {
		logger.Error("Failed to ensure WireGuard targets: %v", err)
	}

	logger.Info("Client connectivity setup. Ready to accept connections from clients!")
}

// SetCerts replaces the TLSCertID lookup table used by resolveTLS. The server
// sends the complete set of referenced certs on every full sync, so this is a
// wholesale replacement rather than an incremental merge.
func (s *WireGuardService) SetCerts(certs []CertData) {
	m := make(map[string]CertPair, len(certs))
	for _, c := range certs {
		m[c.ID] = CertPair{Cert: c.Cert, Key: c.Key}
	}
	s.certsMu.Lock()
	s.certs = m
	s.certsMu.Unlock()
}

// resolveTLS returns the PEM cert/key to use for target's incoming HTTPS
// termination: target.TLSCertID looked up in the certs table if set, falling
// back to the target's own inline TLSCert/TLSKey otherwise.
func (s *WireGuardService) resolveTLS(target Target) (cert, key string) {
	if target.TLSCertID == "" {
		return target.TLSCert, target.TLSKey
	}
	s.certsMu.RLock()
	pair, ok := s.certs[target.TLSCertID]
	s.certsMu.RUnlock()
	if !ok {
		logger.Warn("No cert found for tlsCertId %s, falling back to inline cert on target", target.TLSCertID)
		return target.TLSCert, target.TLSKey
	}
	return pair.Cert, pair.Key
}

// AddCerts upserts the given certs into the lookup table used by resolveTLS,
// without discarding any certs already present. Used for incremental cert
// pushes (e.g. after a renewal) outside of a full newt/sync or
// newt/wg/receive-config, which replace the table wholesale via SetCerts.
func (s *WireGuardService) AddCerts(certs []CertData) {
	if len(certs) == 0 {
		return
	}
	s.certsMu.Lock()
	if s.certs == nil {
		s.certs = make(map[string]CertPair, len(certs))
	}
	for _, c := range certs {
		s.certs[c.ID] = CertPair{Cert: c.Cert, Key: c.Key}
	}
	s.certsMu.Unlock()
}

// RemoveCerts deletes the given cert IDs from the lookup table, e.g. once the
// server knows no target references them anymore.
func (s *WireGuardService) RemoveCerts(ids []string) {
	if len(ids) == 0 {
		return
	}
	s.certsMu.Lock()
	for _, id := range ids {
		delete(s.certs, id)
	}
	s.certsMu.Unlock()
}

// handleAddCerts processes a "newt/certs/add" message: an array of CertData
// to upsert into the cert lookup table.
func (s *WireGuardService) handleAddCerts(msg websocket.WSMessage) {
	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Info("Error marshaling cert add data: %v", err)
		return
	}

	var certs []CertData
	if err := json.Unmarshal(jsonData, &certs); err != nil {
		logger.Warn("Error unmarshaling cert add data: %v", err)
		return
	}

	s.AddCerts(certs)
	logger.Info("Added %d certs", len(certs))
}

// handleRemoveCerts processes a "newt/certs/remove" message: {ids: [...]}
// naming the cert IDs to drop from the lookup table.
func (s *WireGuardService) handleRemoveCerts(msg websocket.WSMessage) {
	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Info("Error marshaling cert remove data: %v", err)
		return
	}

	var data struct {
		IDs []string `json:"ids"`
	}
	if err := json.Unmarshal(jsonData, &data); err != nil {
		logger.Warn("Error unmarshaling cert remove data: %v", err)
		return
	}

	s.RemoveCerts(data.IDs)
	logger.Info("Removed %d certs", len(data.IDs))
}

// handleAddClientIdentities processes a "newt/wg/client-identities/add"
// message: an array of ClientIdentity to upsert into the HTTP proxy's
// identity table.
func (s *WireGuardService) handleAddClientIdentities(msg websocket.WSMessage) {
	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Info("Error marshaling client identities data: %v", err)
		return
	}

	var identities []netstack2.ClientIdentity
	if err := json.Unmarshal(jsonData, &identities); err != nil {
		logger.Warn("Error unmarshaling client identities data: %v", err)
		return
	}

	if s.tnet == nil {
		// Native interface mode - proxy features not available, skip silently
		logger.Debug("Skipping client identities - using native interface (no proxy support)")
		return
	}

	s.tnet.AddClientIdentities(identities)
	logger.Info("Added %d client identities", len(identities))
}

// Sync synchronizes the clients WireGuard peers and targets with the desired state
// received as part of the main newt/sync message.
func (s *WireGuardService) Sync(peers []Peer, targets []Target, identities []netstack2.ClientIdentity) {
	if err := s.syncPeers(peers); err != nil {
		logger.Error("Failed to sync client peers: %v", err)
	}

	if s.tnet != nil {
		s.tnet.ReplaceClientIdentities(identities)
	}

	if err := s.syncTargets(targets); err != nil {
		logger.Error("Failed to sync client targets: %v", err)
	}
}

// syncPeers synchronizes the current peers with the desired state
// It removes peers not in the desired list and adds missing ones
func (s *WireGuardService) syncPeers(desiredPeers []Peer) error {
	if s.device == nil {
		return fmt.Errorf("WireGuard device is not initialized")
	}

	// Get current peers from the device
	currentConfig, err := s.device.IpcGet()
	if err != nil {
		return fmt.Errorf("failed to get current device config: %v", err)
	}

	// Parse current peer public keys
	lines := strings.Split(currentConfig, "\n")
	currentPeerKeys := make(map[string]bool)
	for _, line := range lines {
		if strings.HasPrefix(line, "public_key=") {
			pubKey := strings.TrimPrefix(line, "public_key=")
			currentPeerKeys[pubKey] = true
		}
	}

	// Build a map of desired peers by their public key (normalized)
	desiredPeerMap := make(map[string]Peer)
	for _, peer := range desiredPeers {
		// Normalize the public key for comparison
		pubKey, err := wgtypes.ParseKey(peer.PublicKey)
		if err != nil {
			logger.Warn("Invalid public key in desired peers: %s", peer.PublicKey)
			continue
		}
		normalizedKey := hex.EncodeToString(pubKey[:])
		desiredPeerMap[normalizedKey] = peer
	}

	// Remove peers that are not in the desired list
	for currentKey := range currentPeerKeys {
		if _, exists := desiredPeerMap[currentKey]; !exists {
			// Parse the key back to get the original format for removal
			removeConfig := fmt.Sprintf("public_key=%s\nremove=true", currentKey)
			if err := s.device.IpcSet(removeConfig); err != nil {
				logger.Warn("Failed to remove peer %s during sync: %v", currentKey, err)
			} else {
				logger.Info("Removed peer %s during sync", currentKey)
			}
		}
	}

	// Add peers that are missing
	for normalizedKey, peer := range desiredPeerMap {
		if _, exists := currentPeerKeys[normalizedKey]; !exists {
			if err := s.addPeerToDevice(peer); err != nil {
				logger.Warn("Failed to add peer %s during sync: %v", peer.PublicKey, err)
			} else {
				logger.Info("Added peer %s during sync", peer.PublicKey)
			}
		}
	}

	return nil
}

// syncTargets synchronizes the current targets with the desired state.
// A sync represents the full authoritative state from the server, so rather
// than diffing against the currently installed rules (which can miss
// changes to a rule's contents when its source/dest prefix key is
// unchanged - e.g. a RewriteTo update), we just rebuild the entire rule set
// from scratch on every sync. This guarantees no stale rule can survive.
func (s *WireGuardService) syncTargets(desiredTargets []Target) error {
	if s.tnet == nil {
		// Native interface mode - proxy features not available, skip silently
		logger.Debug("Skipping target sync - using native interface (no proxy support)")
		return nil
	}

	var rules []netstack2.SubnetRule
	for _, target := range desiredTargets {
		destPrefix, err := netip.ParsePrefix(target.DestPrefix)
		if err != nil {
			logger.Warn("Invalid dest prefix %s during sync: %v", target.DestPrefix, err)
			continue
		}

		var portRanges []netstack2.PortRange
		for _, pr := range target.PortRange {
			portRanges = append(portRanges, netstack2.PortRange{
				Min:      pr.Min,
				Max:      pr.Max,
				Protocol: pr.Protocol,
			})
		}

		for _, sp := range resolveSourcePrefixes(target) {
			sourcePrefix, err := netip.ParsePrefix(sp)
			if err != nil {
				logger.Warn("Invalid source prefix %s during sync: %v", sp, err)
				continue
			}

			tlsCert, tlsKey := s.resolveTLS(target)
			rules = append(rules, netstack2.SubnetRule{
				SourcePrefix: sourcePrefix,
				DestPrefix:   destPrefix,
				RewriteTo:    target.RewriteTo,
				PortRanges:   portRanges,
				DisableIcmp:  target.DisableIcmp,
				ResourceId:   target.ResourceId,
				Protocol:     target.Protocol,
				HTTPTargets:  target.HTTPTargets,
				TLSCert:      tlsCert,
				TLSKey:       tlsKey,
			})
		}
	}

	s.tnet.ReplaceProxySubnetRules(rules)
	logger.Info("Synced targets: %d rules installed", len(rules))

	return nil
}

func (s *WireGuardService) ensureWireguardInterface(wgconfig WgConfig) error {
	s.mu.Lock()

	interfaceAddress, tunnelIP, err := normalizeInterfaceAddress(wgconfig.IpAddress)
	if err != nil {
		s.mu.Unlock()
		return err
	}

	// The IPv6 address is optional: without it (an older server, or one
	// with IPv6 over the tunnel turned off) the site is IPv4-only on the
	// tunnel as before. IPv6 resources are proxied either way.
	var interfaceAddressV6 string
	var tunnelIPv6 netip.Addr
	if wgconfig.IPv6Address != "" {
		if a, ip, err := normalizeInterfaceAddress(wgconfig.IPv6Address); err != nil || !ip.Is6() {
			logger.Warn("Ignoring invalid tunnel IPv6 address %q", wgconfig.IPv6Address)
		} else {
			interfaceAddressV6, tunnelIPv6 = a, ip
		}
	}

	if s.useNativeInterface {
		// Create native TUN device
		var interfaceName = s.interfaceName
		if runtime.GOOS == "darwin" {
			interfaceName, err = network.FindUnusedUTUN()
			if err != nil {
				s.mu.Unlock()
				return fmt.Errorf("failed to find unused utun: %v", err)
			}
		}

		s.tun, err = tun.CreateTUN(interfaceName, s.mtu)
		if err != nil {
			s.mu.Unlock()
			return fmt.Errorf("failed to create native TUN device: %v", err)
		}

		// Get the real interface name (may differ on some platforms)
		if realName, err := s.tun.Name(); err == nil {
			interfaceName = realName
		}

		s.TunnelIP = tunnelIP.String()
		// s.tnet is nil for native interface - proxy features not available
		s.tnet = nil

		// Create WireGuard device using the shared bind
		s.device = device.NewDevice(s.tun, s.sharedBind, device.NewLogger(
			device.LogLevelSilent,
			"client-wireguard: ",
		))

		fileUAPI, err := func() (*os.File, error) {
			return newtDevice.UapiOpen(interfaceName)
		}()
		if err != nil {
			logger.Error("UAPI listen error: %v", err)
		}

		uapiListener, err := newtDevice.UapiListen(interfaceName, fileUAPI)
		if err != nil {
			logger.Error("Failed to listen on uapi socket: %v", err)
			os.Exit(1)
		}

		go func() {
			for {
				conn, err := uapiListener.Accept()
				if err != nil {

					return
				}
				go s.device.IpcHandle(conn)
			}
		}()
		logger.Info("UAPI listener started")

		// Configure WireGuard with private key
		config := fmt.Sprintf("private_key=%s", hex.EncodeToString(s.key[:]))

		err = s.device.IpcSet(config)
		if err != nil {
			s.mu.Unlock()
			return fmt.Errorf("failed to configure WireGuard device: %v", err)
		}

		// Bring up the device
		err = s.device.Up()
		if err != nil {
			s.mu.Unlock()
			return fmt.Errorf("failed to bring up WireGuard device: %v", err)
		}

		// Configure the network interface with IP address
		if err := network.ConfigureInterface(interfaceName, interfaceAddress, s.mtu); err != nil {
			s.mu.Unlock()
			return fmt.Errorf("failed to configure interface: %v", err)
		}
		// Clients reach IPv6 resources through the host's own IPv6
		// forwarding, which needs the route to their tunnel addresses that
		// this address's prefix provides.
		if interfaceAddressV6 != "" {
			if err := network.AddSecondaryAddress(interfaceName, interfaceAddressV6); err != nil {
				logger.Warn("Failed to add IPv6 address %s to %s, clients will not reach IPv6 resources: %v", interfaceAddressV6, interfaceName, err)
			}
		}

		s.wgTesterServer = wgtester.NewServer("0.0.0.0", s.Port, s.newtId) // TODO: maybe make this the same ip of the wg server?
		err = s.wgTesterServer.Start()
		if err != nil {
			logger.Error("Failed to start WireGuard tester server: %v", err)
		}

		logger.Info("WireGuard native device created and configured on %s", interfaceName)

		s.mu.Unlock()
		return nil
	}

	// Create TUN device and network stack using netstack
	localAddresses := []netip.Addr{tunnelIP}
	if tunnelIPv6.IsValid() {
		localAddresses = append(localAddresses, tunnelIPv6)
	}
	s.tun, s.tnet, err = netstack2.CreateNetTUNWithOptions(
		localAddresses,
		s.dns,
		s.mtu,
		netstack2.NetTunOptions{
			EnableTCPProxy:  true,
			EnableUDPProxy:  true,
			EnableICMPProxy: true,
			EnableTCPRACK:   s.enableTCPRACK,
		},
	)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("failed to create TUN device: %v", err)
	}

	s.TunnelIP = tunnelIP.String()

	// Configure the access log sender to ship compressed session logs via websocket
	s.tnet.SetAccessLogSender(func(data string) error {
		return s.client.SendMessageNoLog("newt/access-log", map[string]interface{}{
			"compressed": data,
		})
	})

	// Configure the HTTP request log sender to ship compressed request logs via websocket
	s.tnet.SetHTTPRequestLogSender(func(data string) error {
		return s.client.SendMessageNoLog("newt/request-log", map[string]interface{}{
			"compressed": data,
		})
	})

	// Create WireGuard device using the shared bind
	s.device = device.NewDevice(s.tun, s.sharedBind, device.NewLogger(
		device.LogLevelSilent, // Use silent logging by default - could be made configurable
		"wireguard: ",
	))

	// Configure WireGuard with private key
	config := fmt.Sprintf("private_key=%s", hex.EncodeToString(s.key[:]))

	err = s.device.IpcSet(config)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("failed to configure WireGuard device: %v", err)
	}

	// Bring up the device
	err = s.device.Up()
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("failed to bring up WireGuard device: %v", err)
	}

	logger.Debug("WireGuard netstack device created and configured")

	// Release the mutex before calling the callback
	s.mu.Unlock()

	s.wgTesterServer = wgtester.NewServerWithNetstack("0.0.0.0", s.Port, s.newtId, s.tnet) // TODO: maybe make this the same ip of the wg server?
	err = s.wgTesterServer.Start()
	if err != nil {
		logger.Error("Failed to start WireGuard tester server: %v", err)
	}

	// Start the SSH server on the clients' netstack (port 22).
	// A nil credStore means SSH is disabled (--disable-ssh), so skip starting the server.
	if s.credStore != nil {
		if h, sshErr := startSSHOnNetstack(s.tnet, s.credStore, s.sshSessionLog); sshErr != nil {
			logger.Warn("nativessh: not starting SSH server on clients netstack: %v", sshErr)
		} else {
			s.sshServer = h
		}
	}

	// Note: we already unlocked above, so don't use defer unlock

	// Apply any pending blocked state to the newly created proxy handler
	if s.blocked.Load() {
		if ph := s.tnet.GetProxyHandler(); ph != nil {
			ph.SetBlocked(true)
		}
	}

	return nil
}

func (s *WireGuardService) ensureWireguardPeers(peers []Peer) error {
	// For netstack, we need to manage peers differently
	// We'll configure peers directly on the device using IPC

	// Check if device is initialized
	if s.device == nil {
		return fmt.Errorf("WireGuard device is not initialized")
	}

	// First, clear all existing peers by getting current config and removing them
	currentConfig, err := s.device.IpcGet()
	if err != nil {
		return fmt.Errorf("failed to get current device config: %v", err)
	}

	// Parse current peers and remove them
	lines := strings.Split(currentConfig, "\n")
	var currentPeerKeys []string
	for _, line := range lines {
		if strings.HasPrefix(line, "public_key=") {
			pubKey := strings.TrimPrefix(line, "public_key=")
			currentPeerKeys = append(currentPeerKeys, pubKey)
		}
	}

	// Remove existing peers
	for _, pubKey := range currentPeerKeys {
		removeConfig := fmt.Sprintf("public_key=%s\nremove=true", pubKey)
		if err := s.device.IpcSet(removeConfig); err != nil {
			logger.Warn("Failed to remove peer %s: %v", pubKey, err)
		}
	}

	// Add new peers
	for _, peer := range peers {
		if err := s.addPeerToDevice(peer); err != nil {
			return fmt.Errorf("failed to add peer: %v", err)
		}
	}

	return nil
}

// resolveSourcePrefixes returns the effective list of source prefixes for a target,
// supporting both the legacy single SourcePrefix field and the new SourcePrefixes array.
// If SourcePrefixes is non-empty it takes precedence; otherwise SourcePrefix is used.
func resolveSourcePrefixes(target Target) []string {
	if len(target.SourcePrefixes) > 0 {
		return target.SourcePrefixes
	}
	if target.SourcePrefix != "" {
		return []string{target.SourcePrefix}
	}
	return nil
}

func (s *WireGuardService) ensureTargets(targets []Target) error {
	if s.tnet == nil {
		// Native interface mode - proxy features not available, skip silently
		logger.Debug("Skipping target configuration - using native interface (no proxy support)")
		return nil
	}

	for _, target := range targets {
		destPrefix, err := netip.ParsePrefix(target.DestPrefix)
		if err != nil {
			return fmt.Errorf("invalid CIDR %s: %v", target.DestPrefix, err)
		}

		var portRanges []netstack2.PortRange
		for _, pr := range target.PortRange {
			portRanges = append(portRanges, netstack2.PortRange{
				Min:      pr.Min,
				Max:      pr.Max,
				Protocol: pr.Protocol,
			})
		}

		for _, sp := range resolveSourcePrefixes(target) {
			sourcePrefix, err := netip.ParsePrefix(sp)
			if err != nil {
				return fmt.Errorf("invalid CIDR %s: %v", sp, err)
			}
			tlsCert, tlsKey := s.resolveTLS(target)
			s.tnet.AddProxySubnetRule(netstack2.SubnetRule{
				SourcePrefix: sourcePrefix,
				DestPrefix:   destPrefix,
				RewriteTo:    target.RewriteTo,
				PortRanges:   portRanges,
				DisableIcmp:  target.DisableIcmp,
				ResourceId:   target.ResourceId,
				Protocol:     target.Protocol,
				HTTPTargets:  target.HTTPTargets,
				TLSCert:      tlsCert,
				TLSKey:       tlsKey,
			})
			logger.Info("Added target subnet from %s to %s rewrite to %s with port ranges: %v", sp, target.DestPrefix, target.RewriteTo, target.PortRange)
		}
	}

	return nil
}

func (s *WireGuardService) addPeerToDevice(peer Peer) error {
	// parse the key first
	pubKey, err := wgtypes.ParseKey(peer.PublicKey)
	if err != nil {
		return fmt.Errorf("failed to parse public key: %v", err)
	}

	// Build IPC configuration string for the peer
	config := fmt.Sprintf("public_key=%s", hex.EncodeToString(pubKey[:]))

	// Add allowed IPs
	for _, allowedIP := range peer.AllowedIPs {
		config += fmt.Sprintf("\nallowed_ip=%s", allowedIP)
	}

	// Add endpoint if specified
	if peer.Endpoint != "" {
		config += fmt.Sprintf("\nendpoint=%s", peer.Endpoint)
	}

	// Add persistent keepalive
	config += "\npersistent_keepalive_interval=25"

	// Apply the configuration
	if err := s.device.IpcSet(config); err != nil {
		return fmt.Errorf("failed to configure peer: %v", err)
	}

	logger.Info("Peer %s added successfully", peer.PublicKey)
	return nil
}

func (s *WireGuardService) handleAddPeer(msg websocket.WSMessage) {
	logger.Debug("Received message: %v", msg.Data)
	var peer Peer

	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Info("Error marshaling data: %v", err)
		return
	}

	if err := json.Unmarshal(jsonData, &peer); err != nil {
		logger.Info("Error unmarshaling target data: %v", err)
		return
	}

	if s.device == nil {
		logger.Info("WireGuard device is not initialized")
		return
	}

	s.holePunchManager.TriggerHolePunch()

	err = s.addPeerToDevice(peer)
	if err != nil {
		logger.Info("Error adding peer: %v", err)
		return
	}
}

func (s *WireGuardService) handleRemovePeer(msg websocket.WSMessage) {
	logger.Debug("Received message: %v", msg.Data)
	// parse the publicKey from the message which is json { "publicKey": "asdfasdfl;akjsdf" }
	type RemoveRequest struct {
		PublicKey string `json:"publicKey"`
	}

	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Info("Error marshaling data: %v", err)
		return
	}

	var request RemoveRequest
	if err := json.Unmarshal(jsonData, &request); err != nil {
		logger.Info("Error unmarshaling data: %v", err)
		return
	}

	if s.device == nil {
		logger.Info("WireGuard device is not initialized")
		return
	}

	if err := s.removePeer(request.PublicKey); err != nil {
		logger.Info("Error removing peer: %v", err)
		return
	}
}

func (s *WireGuardService) removePeer(publicKey string) error {

	// Parse the public key
	pubKey, err := wgtypes.ParseKey(publicKey)
	if err != nil {
		return fmt.Errorf("failed to parse public key: %v", err)
	}

	// Build IPC configuration string to remove the peer
	config := fmt.Sprintf("public_key=%s\nremove=true", hex.EncodeToString(pubKey[:]))

	if err := s.device.IpcSet(config); err != nil {
		return fmt.Errorf("failed to remove peer: %v", err)
	}

	logger.Info("Peer %s removed successfully", publicKey)
	return nil
}

func (s *WireGuardService) handleUpdatePeer(msg websocket.WSMessage) {
	logger.Debug("Received message: %v", msg.Data)
	// Define a struct to match the incoming message structure with optional fields
	type UpdatePeerRequest struct {
		PublicKey  string   `json:"publicKey"`
		AllowedIPs []string `json:"allowedIps,omitempty"`
		Endpoint   string   `json:"endpoint,omitempty"`
	}

	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Info("Error marshaling data: %v", err)
		return
	}

	var request UpdatePeerRequest
	if err := json.Unmarshal(jsonData, &request); err != nil {
		logger.Info("Error unmarshaling peer data: %v", err)
		return
	}

	s.holePunchManager.TriggerHolePunch()

	// Parse the public key
	pubKey, err := wgtypes.ParseKey(request.PublicKey)
	if err != nil {
		logger.Info("Failed to parse public key: %v", err)
		return
	}

	if s.device == nil {
		logger.Info("WireGuard device is not initialized")
		return
	}

	// Build IPC configuration string to update the peer
	config := fmt.Sprintf("public_key=%s\nupdate_only=true", hex.EncodeToString(pubKey[:]))

	// Handle AllowedIPs update
	if len(request.AllowedIPs) > 0 {
		config += "\nreplace_allowed_ips=true"
		for _, allowedIP := range request.AllowedIPs {
			config += fmt.Sprintf("\nallowed_ip=%s", allowedIP)
		}
		logger.Info("Updating AllowedIPs for peer %s", request.PublicKey)
	}

	// Handle Endpoint field special case
	endpointSpecified := false
	for key := range msg.Data.(map[string]interface{}) {
		if key == "endpoint" {
			endpointSpecified = true
			break
		}
	}

	if endpointSpecified {
		if request.Endpoint != "" {
			config += fmt.Sprintf("\nendpoint=%s", request.Endpoint)
			logger.Info("Updating Endpoint for peer %s to %s", request.PublicKey, request.Endpoint)
		} else {
			config += "\nendpoint=0.0.0.0:0" // Remove endpoint
			logger.Info("Removing Endpoint for peer %s", request.PublicKey)
		}
	}

	// Always set persistent keepalive
	config += "\npersistent_keepalive_interval=25"

	// Apply the configuration update
	if err := s.device.IpcSet(config); err != nil {
		logger.Info("Error updating peer configuration: %v", err)
		return
	}

	logger.Info("Peer %s updated successfully", request.PublicKey)
}

// handlePunchPeer opens this side's NAT and firewall towards clients that are
// about to test whether they can connect directly. Nothing is sent to an endpoint
// a client isn't using otherwise, so its test packets would be dropped. A client
// can be listed more than once, with an endpoint for each address family.
func (s *WireGuardService) handlePunchPeer(msg websocket.WSMessage) {
	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Info("Error marshaling data: %v", err)
		return
	}

	var request struct {
		Peers []struct {
			PublicKey string `json:"publicKey"`
			Endpoint  string `json:"endpoint"`
		} `json:"peers"`
	}
	if err := json.Unmarshal(jsonData, &request); err != nil {
		logger.Info("Error unmarshaling punch data: %v", err)
		return
	}

	for _, peer := range request.Peers {
		logger.Debug("Hole punching peer %s at %s", peer.PublicKey, peer.Endpoint)
		if err := s.peerPuncher.Punch(peer.Endpoint); err != nil {
			logger.Warn("Cannot hole punch peer %s: %v", peer.PublicKey, err)
		}
	}
}

func (s *WireGuardService) periodicBandwidthCheck() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		if err := s.reportPeerBandwidth(); err != nil {
			logger.Info("Failed to report peer bandwidth: %v", err)
		}
	}
}

func (s *WireGuardService) calculatePeerBandwidth() ([]PeerBandwidth, error) {
	if s.device == nil {
		return []PeerBandwidth{}, nil
	}

	// Get device statistics using IPC
	stats, err := s.device.IpcGet()
	if err != nil {
		return nil, fmt.Errorf("failed to get device statistics: %v", err)
	}

	peerBandwidths := []PeerBandwidth{}
	now := time.Now()

	s.mu.Lock()
	defer s.mu.Unlock()

	// Parse the IPC response to extract peer statistics
	lines := strings.Split(stats, "\n")
	var currentPubKey string
	var rxBytes, txBytes int64

	for _, line := range lines {
		if strings.HasPrefix(line, "public_key=") {
			// Process previous peer if we have one
			if currentPubKey != "" {
				bandwidth := s.processPeerBandwidth(currentPubKey, rxBytes, txBytes, now)
				if bandwidth != nil {
					peerBandwidths = append(peerBandwidths, *bandwidth)
				}
			}
			// Start new peer
			currentPubKey = strings.TrimPrefix(line, "public_key=")
			rxBytes = 0
			txBytes = 0
		} else if strings.HasPrefix(line, "rx_bytes=") {
			rxBytes, _ = strconv.ParseInt(strings.TrimPrefix(line, "rx_bytes="), 10, 64)
		} else if strings.HasPrefix(line, "tx_bytes=") {
			txBytes, _ = strconv.ParseInt(strings.TrimPrefix(line, "tx_bytes="), 10, 64)
		}
	}

	// Process the last peer
	if currentPubKey != "" {
		bandwidth := s.processPeerBandwidth(currentPubKey, rxBytes, txBytes, now)
		if bandwidth != nil {
			peerBandwidths = append(peerBandwidths, *bandwidth)
		}
	}

	// Clean up old peers
	devicePeers := make(map[string]bool)
	lines = strings.Split(stats, "\n")
	for _, line := range lines {
		if strings.HasPrefix(line, "public_key=") {
			pubKey := strings.TrimPrefix(line, "public_key=")
			devicePeers[pubKey] = true
		}
	}

	for publicKey := range s.lastReadings {
		if !devicePeers[publicKey] {
			delete(s.lastReadings, publicKey)
		}
	}

	// parse the public keys and have them as base64 in the opposite order to fixKey
	for i := range peerBandwidths {
		b64, err := util.UnfixKey(peerBandwidths[i].PublicKey) // its in the long form but we need base64
		if err != nil {
			logger.Warn("Invalid peer public key from WireGuard device: %v", err)
			continue
		}
		peerBandwidths[i].PublicKey = b64
	}

	return peerBandwidths, nil
}

func (s *WireGuardService) processPeerBandwidth(publicKey string, rxBytes, txBytes int64, now time.Time) *PeerBandwidth {
	currentReading := PeerReading{
		BytesReceived:    rxBytes,
		BytesTransmitted: txBytes,
		LastChecked:      now,
	}

	var bytesInDiff, bytesOutDiff float64
	lastReading, exists := s.lastReadings[publicKey]

	if exists {
		timeDiff := currentReading.LastChecked.Sub(lastReading.LastChecked).Seconds()
		if timeDiff > 0 {
			// Calculate bytes transferred since last reading
			bytesInDiff = float64(currentReading.BytesReceived - lastReading.BytesReceived)
			bytesOutDiff = float64(currentReading.BytesTransmitted - lastReading.BytesTransmitted)

			// Handle counter wraparound (if the counter resets or overflows)
			if bytesInDiff < 0 {
				bytesInDiff = float64(currentReading.BytesReceived)
			}
			if bytesOutDiff < 0 {
				bytesOutDiff = float64(currentReading.BytesTransmitted)
			}

			// Convert to MB
			bytesInMB := bytesInDiff / (1024 * 1024)
			bytesOutMB := bytesOutDiff / (1024 * 1024)

			// Update the last reading
			s.lastReadings[publicKey] = currentReading

			// Only return bandwidth data if there was an increase
			if bytesInDiff > 0 || bytesOutDiff > 0 {
				return &PeerBandwidth{
					PublicKey: publicKey,
					BytesIn:   bytesInMB,
					BytesOut:  bytesOutMB,
				}
			}

			return nil
		}
	}

	// For first reading or if readings are too close together, don't report
	s.lastReadings[publicKey] = currentReading
	return nil
}

func (s *WireGuardService) reportPeerBandwidth() error {
	bandwidths, err := s.calculatePeerBandwidth()
	if err != nil {
		return fmt.Errorf("failed to calculate peer bandwidth: %v", err)
	}

	err = s.client.SendMessageNoLog("newt/receive-bandwidth", map[string]interface{}{
		"bandwidthData": bandwidths,
	})
	if err != nil {
		return fmt.Errorf("failed to send bandwidth data: %v", err)
	}

	return nil
}

// filterReadOnlyFields removes read-only fields from WireGuard IPC configuration
func (s *WireGuardService) handleAddTarget(msg websocket.WSMessage) {
	logger.Debug("Received message: %v", msg.Data)

	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Info("Error marshaling data: %v", err)
		return
	}

	if s.tnet == nil {
		// Native interface mode - proxy features not available, skip silently
		logger.Debug("Skipping add target - using native interface (no proxy support)")
		return
	}

	// Try to unmarshal as array first
	var targets []Target
	if err := json.Unmarshal(jsonData, &targets); err != nil {
		logger.Warn("Error unmarshaling target data: %v", err)
		return
	}

	// Process all targets
	for _, target := range targets {
		destPrefix, err := netip.ParsePrefix(target.DestPrefix)
		if err != nil {
			logger.Info("Invalid CIDR %s: %v", target.DestPrefix, err)
			continue
		}

		var portRanges []netstack2.PortRange
		for _, pr := range target.PortRange {
			portRanges = append(portRanges, netstack2.PortRange{
				Min:      pr.Min,
				Max:      pr.Max,
				Protocol: pr.Protocol,
			})
		}

		for _, sp := range resolveSourcePrefixes(target) {
			sourcePrefix, err := netip.ParsePrefix(sp)
			if err != nil {
				logger.Info("Invalid CIDR %s: %v", sp, err)
				continue
			}
			tlsCert, tlsKey := s.resolveTLS(target)
			s.tnet.AddProxySubnetRule(netstack2.SubnetRule{
				SourcePrefix: sourcePrefix,
				DestPrefix:   destPrefix,
				RewriteTo:    target.RewriteTo,
				PortRanges:   portRanges,
				DisableIcmp:  target.DisableIcmp,
				ResourceId:   target.ResourceId,
				Protocol:     target.Protocol,
				HTTPTargets:  target.HTTPTargets,
				TLSCert:      tlsCert,
				TLSKey:       tlsKey,
			})
			logger.Info("Added target subnet from %s to %s rewrite to %s with port ranges: %v", sp, target.DestPrefix, target.RewriteTo, target.PortRange)
		}
	}
}

// filterReadOnlyFields removes read-only fields from WireGuard IPC configuration
func (s *WireGuardService) handleRemoveTarget(msg websocket.WSMessage) {
	logger.Debug("Received message: %v", msg.Data)

	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Info("Error marshaling data: %v", err)
		return
	}

	if s.tnet == nil {
		// Native interface mode - proxy features not available, skip silently
		logger.Debug("Skipping remove target - using native interface (no proxy support)")
		return
	}

	// Try to unmarshal as array first
	var targets []Target
	if err := json.Unmarshal(jsonData, &targets); err != nil {
		logger.Warn("Error unmarshaling target data: %v", err)
		return
	}

	// Process all targets
	for _, target := range targets {
		destPrefix, err := netip.ParsePrefix(target.DestPrefix)
		if err != nil {
			logger.Info("Invalid CIDR %s: %v", target.DestPrefix, err)
			continue
		}

		for _, sp := range resolveSourcePrefixes(target) {
			sourcePrefix, err := netip.ParsePrefix(sp)
			if err != nil {
				logger.Info("Invalid CIDR %s: %v", sp, err)
				continue
			}
			s.tnet.RemoveProxySubnetRule(sourcePrefix, destPrefix, target.ResourceId)
			logger.Info("Removed target subnet %s with destination %s", sp, target.DestPrefix)
		}
	}
}

func (s *WireGuardService) handleUpdateTarget(msg websocket.WSMessage) {
	logger.Debug("Received message: %v", msg.Data)

	// you are going to get a oldTarget and a newTarget in the message
	type UpdateTargetRequest struct {
		OldTargets []Target `json:"oldTargets"`
		NewTargets []Target `json:"newTargets"`
	}

	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Info("Error marshaling data: %v", err)
		return
	}

	if s.tnet == nil {
		// Native interface mode - proxy features not available, skip silently
		logger.Debug("Skipping update target - using native interface (no proxy support)")
		return
	}

	// Try to unmarshal as array first
	var requests UpdateTargetRequest
	if err := json.Unmarshal(jsonData, &requests); err != nil {
		logger.Warn("Error unmarshaling target data: %v", err)
		return
	}

	// Process all update requests
	for _, target := range requests.OldTargets {
		destPrefix, err := netip.ParsePrefix(target.DestPrefix)
		if err != nil {
			logger.Info("Invalid CIDR %s: %v", target.DestPrefix, err)
			continue
		}

		for _, sp := range resolveSourcePrefixes(target) {
			sourcePrefix, err := netip.ParsePrefix(sp)
			if err != nil {
				logger.Info("Invalid CIDR %s: %v", sp, err)
				continue
			}
			s.tnet.RemoveProxySubnetRule(sourcePrefix, destPrefix, target.ResourceId)
			logger.Info("Removed target subnet %s with destination %s", sp, target.DestPrefix)
		}
	}

	for _, target := range requests.NewTargets {
		destPrefix, err := netip.ParsePrefix(target.DestPrefix)
		if err != nil {
			logger.Info("Invalid CIDR %s: %v", target.DestPrefix, err)
			continue
		}

		var portRanges []netstack2.PortRange
		for _, pr := range target.PortRange {
			portRanges = append(portRanges, netstack2.PortRange{
				Min:      pr.Min,
				Max:      pr.Max,
				Protocol: pr.Protocol,
			})
		}

		for _, sp := range resolveSourcePrefixes(target) {
			sourcePrefix, err := netip.ParsePrefix(sp)
			if err != nil {
				logger.Info("Invalid CIDR %s: %v", sp, err)
				continue
			}
			tlsCert, tlsKey := s.resolveTLS(target)
			s.tnet.AddProxySubnetRule(netstack2.SubnetRule{
				SourcePrefix: sourcePrefix,
				DestPrefix:   destPrefix,
				RewriteTo:    target.RewriteTo,
				PortRanges:   portRanges,
				DisableIcmp:  target.DisableIcmp,
				ResourceId:   target.ResourceId,
				Protocol:     target.Protocol,
				HTTPTargets:  target.HTTPTargets,
				TLSCert:      tlsCert,
				TLSKey:       tlsKey,
			})
			logger.Info("Added target subnet from %s to %s rewrite to %s with port ranges: %v", sp, target.DestPrefix, target.RewriteTo, target.PortRange)
		}
	}
}

// filterReadOnlyFields removes read-only fields from WireGuard IPC configuration
func (s *WireGuardService) filterReadOnlyFields(config string) string {
	lines := strings.Split(config, "\n")
	var filteredLines []string

	// List of read-only fields that should not be included in IpcSet
	readOnlyFields := map[string]bool{
		"last_handshake_time_sec":  true,
		"last_handshake_time_nsec": true,
		"rx_bytes":                 true,
		"tx_bytes":                 true,
		"protocol_version":         true,
	}

	for _, line := range lines {
		if line == "" {
			continue
		}

		// Check if this line contains a read-only field
		isReadOnly := false
		for field := range readOnlyFields {
			if strings.HasPrefix(line, field+"=") {
				isReadOnly = true
				break
			}
		}

		// Only include non-read-only lines
		if !isReadOnly {
			filteredLines = append(filteredLines, line)
		}
	}

	return strings.Join(filteredLines, "\n")
}

// sshServerHandle holds the listener so the SSH server can be stopped by
// closing it.
type sshServerHandle struct {
	ln net.Listener
}

func (h *sshServerHandle) stop() {
	_ = h.ln.Close()
}

// startSSHOnNetstack creates a TCP listener on port 22 of the clients' netstack
// and starts serving SSH connections on it in the background. The returned
// handle can be used to stop the server by closing the listener.
func startSSHOnNetstack(tnet *netstack2.Net, creds *nativessh.CredentialStore, sessionLog *nativessh.SessionLogger) (*sshServerHandle, error) {
	srv := nativessh.NewServer(nativessh.ServerConfig{
		Credentials: creds,
		SessionLog:  sessionLog,
	})
	ln, err := tnet.ListenTCP(&net.TCPAddr{Port: 22})
	if err != nil {
		return nil, fmt.Errorf("listen on netstack port 22: %w", err)
	}
	h := &sshServerHandle{ln: ln}
	go func() {
		if err := srv.Serve(ln); err != nil {
			logger.Debug("nativessh: clients netstack server stopped: %v", err)
		}
	}()
	return h, nil
}
