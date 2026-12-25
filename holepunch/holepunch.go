package holepunch

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/fosrl/newt/bind"
	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/tcprelay"
	"github.com/fosrl/newt/util"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	mrand "golang.org/x/exp/rand"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// ExitNode represents a WireGuard exit node for hole punching
type ExitNode struct {
	Endpoint  string `json:"endpoint"`
	RelayPort uint16 `json:"relayPort"`
	PublicKey string `json:"publicKey"`
	SiteIds   []int  `json:"siteIds,omitempty"`
	// Hostname is the name Endpoint was resolved from, for a caller that has
	// to punch one particular address. It is only used to find the exit
	// node's IPv6 address (see PublicIPv6Endpoint).
	Hostname string `json:"-"`
}

// Manager handles UDP hole punching operations
type Manager struct {
	mu         sync.Mutex
	running    bool
	stopChan   chan struct{}
	sharedBind *bind.SharedBind
	ID         string
	token      string
	publicKey  string
	clientType string
	exitNodes  map[string]ExitNode // key is endpoint
	updateChan chan struct{}       // signals the goroutine to refresh exit nodes
	publicDNS  []string

	// triggerAddrCache holds the addresses TriggerHolePunch resolved for each
	// exit node, so a burst of on-demand punches doesn't look up the same
	// names again every time. Keyed by endpoint and relay port.
	triggerAddrCache   map[string]cachedExitNodeAddrs
	triggerAddrCacheMu sync.Mutex

	// reflectMu allows one address reflection at a time (see ipv6.go)
	reflectMu sync.Mutex

	// disabled, when true, makes Start/StartMultipleExitNodes/TriggerHolePunch
	// no-ops so no UDP hole punch packet is ever sent - e.g. a user-configured
	// "disable hole punching" setting must fully suppress outbound hole punch
	// traffic, not just change what's reported to the server (which is all it
	// did before - see https://github.com/fosrl/olm/issues/134).
	disabled bool

	// UDP check and TCP fallback, see udpcheck.go
	tcpRelayDisabled bool
	tcpDialer        tcprelay.Dialer
	udpBlocked       map[*udpCheck]bool   // the ones whose exit node is reached over TCP
	udpChecks        map[string]*udpCheck // by endpoint

	sendHolepunchInterval    time.Duration
	sendHolepunchIntervalMin time.Duration
	sendHolepunchIntervalMax time.Duration
	defaultIntervalMin       time.Duration
	defaultIntervalMax       time.Duration
}

const defaultSendHolepunchIntervalMax = 60 * time.Second
const defaultSendHolepunchIntervalMin = 1 * time.Second

// natKeepaliveInterval is how often a keepalive is sent to each exit node
// between hole punches once the hole punch interval has backed off past it.
// It is under the 30s timeout many NATs (e.g. Linux conntrack) give UDP flows
// that never see a reply, so the NAT mapping - and with it the endpoint the
// server recorded from the last hole punch - stays the same between punches.
const natKeepaliveInterval = 20 * time.Second

// exitNodeResolveTTL bounds how long runMultipleExitNodes reuses its
// startup resolution of exit-node hostnames. DNS answers (and the
// records behind failover/migration) change well past any single
// lookup's lifetime; without periodic re-resolution the manager keeps
// punching the originally resolved IP forever (#355). Matches the
// tester.go address-cache TTL.
const exitNodeResolveTTL = 5 * time.Minute

// shouldRefreshResolution reports whether cached exit-node resolutions
// are stale enough to re-resolve: TTL elapsed, or nothing resolved yet.
func shouldRefreshResolution(resolvedAt time.Time, now time.Time, resolvedCount int) bool {
	if resolvedCount == 0 {
		return true
	}
	return now.Sub(resolvedAt) >= exitNodeResolveTTL
}

// natKeepalivePacket only exists to keep the NAT mapping alive, so it is much
// cheaper for the exit node than a hole punch. Gerbil drops it on sight; older
// gerbils fail to parse the ephemeral key and drop it silently before doing
// any crypto.
var natKeepalivePacket = []byte(`{"ephemeralPublicKey":"keepalive"}`)

// NewManager creates a new hole punch manager
func NewManager(sharedBind *bind.SharedBind, ID string, clientType string, publicKey string, publicDNS []string) *Manager {
	return &Manager{
		sharedBind:               sharedBind,
		ID:                       ID,
		clientType:               clientType,
		publicKey:                publicKey,
		publicDNS:                publicDNS,
		exitNodes:                make(map[string]ExitNode),
		sendHolepunchInterval:    defaultSendHolepunchIntervalMin,
		sendHolepunchIntervalMin: defaultSendHolepunchIntervalMin,
		sendHolepunchIntervalMax: defaultSendHolepunchIntervalMax,
		defaultIntervalMin:       defaultSendHolepunchIntervalMin,
		defaultIntervalMax:       defaultSendHolepunchIntervalMax,
	}
}

// SetEnabled controls whether this manager may send UDP hole punch packets.
// When disabled, Start/StartMultipleExitNodes/TriggerHolePunch are no-ops.
// Safe to call before or after Start; disabling an already-running manager
// stops it immediately.
func (m *Manager) SetEnabled(enabled bool) {
	m.mu.Lock()
	m.disabled = !enabled
	running := m.running
	m.mu.Unlock()

	if m.disabled && running {
		m.Stop()
	}
}

// SetToken updates the authentication token used for hole punching
func (m *Manager) SetToken(token string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.token = token
}

// SetPublicDNS replaces the list of DNS servers used to resolve exit-node
// endpoints.  The servers must be in "host:port" format (e.g. "8.8.8.8:53").
func (m *Manager) SetPublicDNS(servers []string) {
	m.mu.Lock()
	m.publicDNS = servers
	m.mu.Unlock()

	// Resolve again with the new servers.
	m.triggerAddrCacheMu.Lock()
	m.triggerAddrCache = nil
	m.triggerAddrCacheMu.Unlock()
}

// IsRunning returns whether hole punching is currently active
func (m *Manager) IsRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running
}

// Stop stops any ongoing hole punch operations
func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.running {
		return
	}

	if m.stopChan != nil {
		close(m.stopChan)
		m.stopChan = nil
	}

	if m.updateChan != nil {
		close(m.updateChan)
		m.updateChan = nil
	}

	m.running = false
	logger.Info("Hole punch manager stopped")
}

// AddExitNode adds a new exit node to the rotation if it doesn't already exist
func (m *Manager) AddExitNode(exitNode ExitNode) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.exitNodes[exitNode.Endpoint]; exists {
		logger.Debug("Exit node %s already exists in rotation", exitNode.Endpoint)
		return false
	}

	m.exitNodes[exitNode.Endpoint] = exitNode
	logger.Info("Added exit node %s to hole punch rotation", exitNode.Endpoint)

	// Signal the goroutine to refresh if running
	if m.running && m.updateChan != nil {
		select {
		case m.updateChan <- struct{}{}:
		default:
			// Channel full or closed, skip
		}
	}

	return true
}

// RemoveExitNode removes an exit node from the rotation
func (m *Manager) RemoveExitNode(endpoint string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.exitNodes[endpoint]; !exists {
		logger.Debug("Exit node %s not found in rotation", endpoint)
		return false
	}

	delete(m.exitNodes, endpoint)
	logger.Info("Removed exit node %s from hole punch rotation", endpoint)

	// Signal the goroutine to refresh if running
	if m.running && m.updateChan != nil {
		select {
		case m.updateChan <- struct{}{}:
		default:
			// Channel full or closed, skip
		}
	}

	return true
}

/*
RemoveExitNodesByPeer removes the peer ID from the SiteIds list in each exit node.
If the SiteIds list becomes empty after removal, the exit node is removed entirely.
Returns the number of exit nodes removed.
*/
func (m *Manager) RemoveExitNodesByPeer(peerID int) int {
	m.mu.Lock()
	defer m.mu.Unlock()

	removed := 0
	for endpoint, node := range m.exitNodes {
		// Remove peerID from SiteIds if present
		newSiteIds := make([]int, 0, len(node.SiteIds))
		for _, id := range node.SiteIds {
			if id != peerID {
				newSiteIds = append(newSiteIds, id)
			}
		}
		if len(newSiteIds) != len(node.SiteIds) {
			node.SiteIds = newSiteIds
			if len(node.SiteIds) == 0 {
				delete(m.exitNodes, endpoint)
				logger.Info("Removed exit node %s as no more site IDs remain after removing peer %d", endpoint, peerID)
				removed++
			} else {
				m.exitNodes[endpoint] = node
				logger.Info("Removed peer %d from exit node %s site IDs", peerID, endpoint)
			}
		}
	}

	if removed > 0 {
		// Signal the goroutine to refresh if running
		if m.running && m.updateChan != nil {
			select {
			case m.updateChan <- struct{}{}:
			default:
				// Channel full or closed, skip
			}
		}
	}

	return removed
}

// GetExitNodes returns a copy of the current exit nodes
func (m *Manager) GetExitNodes() []ExitNode {
	m.mu.Lock()
	defer m.mu.Unlock()

	nodes := make([]ExitNode, 0, len(m.exitNodes))
	for _, node := range m.exitNodes {
		nodes = append(nodes, node)
	}
	return nodes
}

// SetServerHolepunchInterval sets custom min and max intervals for hole punching.
// This is useful for low power mode where longer intervals are desired.
func (m *Manager) SetServerHolepunchInterval(min, max time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.sendHolepunchIntervalMin = min
	m.sendHolepunchIntervalMax = max
	m.sendHolepunchInterval = min

	logger.Info("Set hole punch intervals: min=%v, max=%v", min, max)

	// Signal the goroutine to apply the new interval if running
	if m.running && m.updateChan != nil {
		select {
		case m.updateChan <- struct{}{}:
		default:
			// Channel full or closed, skip
		}
	}
}

// GetInterval returns the current min and max intervals
func (m *Manager) GetServerHolepunchInterval() (min, max time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sendHolepunchIntervalMin, m.sendHolepunchIntervalMax
}

// ResetServerHolepunchInterval resets the hole punch interval back to the default values.
// This restores normal operation after low power mode or other custom settings.
func (m *Manager) ResetServerHolepunchInterval() {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.sendHolepunchIntervalMin = m.defaultIntervalMin
	m.sendHolepunchIntervalMax = m.defaultIntervalMax
	m.sendHolepunchInterval = m.defaultIntervalMin

	logger.Info("Reset hole punch intervals to defaults: min=%v, max=%v", m.defaultIntervalMin, m.defaultIntervalMax)

	// Signal the goroutine to apply the new interval if running
	if m.running && m.updateChan != nil {
		select {
		case m.updateChan <- struct{}{}:
		default:
			// Channel full or closed, skip
		}
	}
}

// RefreshAddresses resolves every exit node again and sends a hole punch to
// each, for when the host's network changed in a way that may change which
// address (and family) should be used: see util.ResolveDomainAll. Without it
// the running loop keeps punching the addresses it resolved before the
// change until the exit nodes are next updated.
func (m *Manager) RefreshAddresses() {
	m.triggerAddrCacheMu.Lock()
	m.triggerAddrCache = nil
	m.triggerAddrCacheMu.Unlock()

	// UDP may work on the new network, or stop working
	m.kickUDPChecks(true)

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running && m.updateChan != nil {
		select {
		case m.updateChan <- struct{}{}:
		default:
			// A refresh is already pending.
		}
	}
}

// resolveExitNodeAddrs resolves exitNode.Endpoint to every candidate UDP
// address (all address families) it currently has, in preference order (see
// util.ResolveDomainAll). punchExitNode sends to the first that works, so a
// candidate whose family has no route (e.g. IPv4 on an IPv6-only network) is
// skipped. See https://github.com/fosrl/olm/issues/108.
func (m *Manager) resolveExitNodeAddrs(exitNode ExitNode) ([]*net.UDPAddr, error) {
	var hosts []string
	var err error
	if len(m.publicDNS) > 0 {
		hosts, err = util.ResolveDomainAllUpstream(exitNode.Endpoint, m.publicDNS)
	} else {
		hosts, err = util.ResolveDomainAll(exitNode.Endpoint)
	}
	if err != nil {
		return nil, err
	}

	var addrs []*net.UDPAddr
	for _, host := range hosts {
		serverAddr := net.JoinHostPort(host, strconv.Itoa(int(exitNode.RelayPort)))
		remoteAddr, err := net.ResolveUDPAddr("udp", serverAddr)
		if err != nil {
			logger.Error("Failed to resolve UDP address %s: %v", serverAddr, err)
			continue
		}
		addrs = append(addrs, remoteAddr)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no usable addresses resolved for endpoint %s", exitNode.Endpoint)
	}
	return addrs, nil
}

// triggerAddrCacheTTL is how long TriggerHolePunch reuses an exit node's
// resolved addresses. Short, so a DNS change still takes effect quickly.
const triggerAddrCacheTTL = 30 * time.Second

type cachedExitNodeAddrs struct {
	addrs      []*net.UDPAddr
	resolvedAt time.Time
}

// resolveExitNodeAddrsCached is resolveExitNodeAddrs with a short cache, for
// TriggerHolePunch: a client adding thousands of peers can ask for many
// on-demand punches in a row.
func (m *Manager) resolveExitNodeAddrsCached(exitNode ExitNode) ([]*net.UDPAddr, error) {
	key := net.JoinHostPort(exitNode.Endpoint, strconv.Itoa(int(exitNode.RelayPort)))

	m.triggerAddrCacheMu.Lock()
	cached, ok := m.triggerAddrCache[key]
	m.triggerAddrCacheMu.Unlock()
	if ok && time.Since(cached.resolvedAt) < triggerAddrCacheTTL {
		return cached.addrs, nil
	}

	addrs, err := m.resolveExitNodeAddrs(exitNode)
	if err != nil {
		return nil, err
	}

	m.triggerAddrCacheMu.Lock()
	if m.triggerAddrCache == nil {
		m.triggerAddrCache = make(map[string]cachedExitNodeAddrs)
	}
	m.triggerAddrCache[key] = cachedExitNodeAddrs{addrs: addrs, resolvedAt: time.Now()}
	m.triggerAddrCacheMu.Unlock()

	return addrs, nil
}

// TriggerHolePunch sends an immediate hole punch packet to all configured exit nodes
// This is useful for triggering hole punching on demand without waiting for the interval
func (m *Manager) TriggerHolePunch() error {
	m.mu.Lock()

	if m.disabled {
		m.mu.Unlock()
		return fmt.Errorf("hole punching is disabled")
	}

	if len(m.exitNodes) == 0 {
		m.mu.Unlock()
		return fmt.Errorf("no exit nodes configured")
	}

	// Get a copy of exit nodes to work with
	currentExitNodes := make([]ExitNode, 0, len(m.exitNodes))
	for _, node := range m.exitNodes {
		currentExitNodes = append(currentExitNodes, node)
	}
	m.mu.Unlock()

	m.kickUDPChecks(false)

	logger.Info("Triggering on-demand hole punch to %d exit nodes", len(currentExitNodes))

	// Send hole punch to all exit nodes
	successCount := 0
	for _, exitNode := range currentExitNodes {
		remoteAddrs, err := m.resolveExitNodeAddrsCached(exitNode)
		if err != nil {
			logger.Warn("Failed to resolve endpoint %s: %v", exitNode.Endpoint, err)
			continue
		}

		remoteAddr, err := m.punchExitNode(remoteAddrs, exitNode.PublicKey)
		if err != nil {
			logger.Warn("Failed to send on-demand hole punch to %s: %v", exitNode.Endpoint, err)
			continue
		}
		logger.Debug("Sent on-demand hole punch to %s (%s)", exitNode.Endpoint, remoteAddr)
		successCount++
	}

	if successCount == 0 {
		return fmt.Errorf("failed to send hole punch to any exit node")
	}

	logger.Info("Successfully sent on-demand hole punch to %d/%d exit nodes", successCount, len(currentExitNodes))
	return nil
}

// StartMultipleExitNodes starts hole punching to multiple exit nodes
func (m *Manager) StartMultipleExitNodes(exitNodes []ExitNode) error {
	m.mu.Lock()

	if m.disabled {
		m.mu.Unlock()
		logger.Debug("Hole punching is disabled, ignoring start request")
		return fmt.Errorf("hole punching is disabled")
	}

	if m.running {
		m.mu.Unlock()
		logger.Debug("UDP hole punch already running, skipping new request")
		return fmt.Errorf("hole punch already running")
	}

	// Populate exit nodes map
	m.exitNodes = make(map[string]ExitNode)
	for _, node := range exitNodes {
		m.exitNodes[node.Endpoint] = node
	}

	m.running = true
	m.stopChan = make(chan struct{})
	m.updateChan = make(chan struct{}, 1)
	stopChan, updateChan := m.stopChan, m.updateChan
	m.mu.Unlock()

	logger.Debug("Starting UDP hole punch to %d exit nodes with shared bind", len(exitNodes))

	go m.runMultipleExitNodes(stopChan, updateChan)

	return nil
}

// Start starts hole punching with the current set of exit nodes
func (m *Manager) Start() error {
	m.mu.Lock()

	if m.disabled {
		m.mu.Unlock()
		logger.Debug("Hole punching is disabled, ignoring start request")
		return fmt.Errorf("hole punching is disabled")
	}

	if m.running {
		m.mu.Unlock()
		logger.Debug("UDP hole punch already running")
		return fmt.Errorf("hole punch already running")
	}

	m.running = true
	m.stopChan = make(chan struct{})
	m.updateChan = make(chan struct{}, 1)
	stopChan, updateChan := m.stopChan, m.updateChan
	nodeCount := len(m.exitNodes)
	m.mu.Unlock()

	if nodeCount == 0 {
		logger.Info("Starting UDP hole punch manager (waiting for exit nodes to be added)")
	} else {
		logger.Info("Starting UDP hole punch with %d exit nodes", nodeCount)
	}

	go m.runMultipleExitNodes(stopChan, updateChan)

	return nil
}

// runMultipleExitNodes performs hole punching to multiple exit nodes
func (m *Manager) runMultipleExitNodes(stopChan, updateChan <-chan struct{}) {
	checks := newUDPChecks(m)
	defer func() {
		checks.stop()
		logger.Info("UDP hole punch goroutine ended for all exit nodes")
	}()

	// Resolve all endpoints upfront. Each exit node keeps its candidate
	// addresses in preference order; active is the one the last hole punch
	// went to, which NAT keepalives follow.
	type resolvedExitNode struct {
		remoteAddrs  []*net.UDPAddr
		active       *net.UDPAddr
		publicKey    string
		endpointName string
	}

	resolveNodes := func() []resolvedExitNode {
		m.mu.Lock()
		currentExitNodes := make([]ExitNode, 0, len(m.exitNodes))
		for _, node := range m.exitNodes {
			currentExitNodes = append(currentExitNodes, node)
		}
		m.mu.Unlock()

		var resolvedNodes []resolvedExitNode
		for _, exitNode := range currentExitNodes {
			remoteAddrs, err := m.resolveExitNodeAddrs(exitNode)
			if err != nil {
				logger.Warn("Failed to resolve endpoint %s: %v", exitNode.Endpoint, err)
				continue
			}

			resolvedNodes = append(resolvedNodes, resolvedExitNode{
				remoteAddrs:  remoteAddrs,
				publicKey:    exitNode.PublicKey,
				endpointName: exitNode.Endpoint,
			})
			logger.Debug("Resolved exit node: %s -> %v", exitNode.Endpoint, remoteAddrs)
		}
		current := make(map[string][]*net.UDPAddr, len(resolvedNodes))
		for _, node := range resolvedNodes {
			current[node.endpointName] = node.remoteAddrs
		}
		checks.update(currentExitNodes, current)
		return resolvedNodes
	}

	// punchAll sends one hole punch to each exit node. Failures are logged at
	// debug level except on the first round, which logs warnings.
	punchAll := func(nodes []resolvedExitNode, firstRound bool) {
		for i := range nodes {
			node := &nodes[i]
			addr, err := m.punchExitNode(node.remoteAddrs, node.publicKey)
			if err != nil {
				if firstRound {
					logger.Warn("Failed to send initial hole punch to %s: %v", node.endpointName, err)
				} else {
					logger.Debug("Failed to send hole punch to %s: %v", node.endpointName, err)
				}
				continue
			}
			node.active = addr
		}
	}

	resolvedNodes := resolveNodes()
	resolvedAt := time.Now()

	if len(resolvedNodes) == 0 {
		logger.Info("No exit nodes available yet, waiting for nodes to be added")
	} else {
		// Send initial hole punch to all exit nodes
		punchAll(resolvedNodes, true)
	}

	// Start with minimum interval
	m.mu.Lock()
	m.sendHolepunchInterval = m.sendHolepunchIntervalMin
	m.mu.Unlock()

	ticker := time.NewTicker(m.sendHolepunchInterval)
	defer ticker.Stop()

	keepaliveTicker := time.NewTicker(natKeepaliveInterval)
	defer keepaliveTicker.Stop()

	for {
		select {
		case <-stopChan:
			logger.Debug("Hole punch stopped by signal")
			return
		case _, ok := <-updateChan:
			if !ok { // closed by Stop
				return
			}
			// Re-resolve exit nodes when update is signaled
			logger.Info("Refreshing exit nodes for hole punching")
			resolvedNodes = resolveNodes()
			resolvedAt = time.Now()
			if len(resolvedNodes) == 0 {
				logger.Warn("No exit nodes available after refresh")
			} else {
				logger.Info("Updated resolved nodes count: %d", len(resolvedNodes))
			}
			// Reset interval to minimum on update
			m.mu.Lock()
			m.sendHolepunchInterval = m.sendHolepunchIntervalMin
			m.mu.Unlock()
			ticker.Reset(m.sendHolepunchInterval)
			// Send immediate hole punch to newly resolved nodes
			punchAll(resolvedNodes, false)
		case <-keepaliveTicker.C:
			// Only needed once hole punches are further apart than the
			// keepalive interval. Custom longer intervals (olm low power mode)
			// are there to save battery, so let the mapping lapse then.
			m.mu.Lock()
			needKeepalive := m.sendHolepunchInterval > natKeepaliveInterval &&
				m.sendHolepunchIntervalMax <= m.defaultIntervalMax
			m.mu.Unlock()
			if !needKeepalive {
				continue
			}
			for _, node := range resolvedNodes {
				if node.active == nil {
					continue
				}
				if _, err := m.sharedBind.WriteToUDP(natKeepalivePacket, node.active); err != nil {
					logger.Debug("Failed to send NAT keepalive to %s: %v", node.endpointName, err)
				}
			}
		case <-ticker.C:
			// Re-resolve when the cached answers are stale, so a DNS
			// change (failover, migration, external-dns update) takes
			// effect without restarting newt (#355).
			if shouldRefreshResolution(resolvedAt, time.Now(), len(resolvedNodes)) {
				refreshed := resolveNodes()
				if len(refreshed) > 0 {
					resolvedNodes = refreshed
				}
				resolvedAt = time.Now()
			}
			// Send hole punch to all exit nodes (if any are available)
			if len(resolvedNodes) > 0 {
				punchAll(resolvedNodes, false)
				// Exponential backoff: double the interval up to max
				m.mu.Lock()
				newInterval := m.sendHolepunchInterval * 2
				if newInterval > m.sendHolepunchIntervalMax {
					newInterval = m.sendHolepunchIntervalMax
				}
				if newInterval != m.sendHolepunchInterval {
					m.sendHolepunchInterval = newInterval
					ticker.Reset(m.sendHolepunchInterval)
					logger.Debug("Increased hole punch interval to %v", m.sendHolepunchInterval)
				}
				m.mu.Unlock()
			}
		}
	}
}

// sendHolePunch sends an encrypted hole punch packet using the shared bind
// punchExitNode sends a hole punch to the first of addrs (in the preference
// order util.ResolveDomainAll returns) that the socket accepts it for, and
// returns that address. Only one address gets the punch: the NAT mapping is
// different per address family, so punching over both would make gerbil
// report two endpoints for this peer and Pangolin flip between them. The
// first address is also the one the WireGuard endpoint resolves to, so the
// endpoint gerbil reports matches where WireGuard traffic comes from. A send
// error (e.g. no route for that family right now) moves on to the next.
func (m *Manager) punchExitNode(addrs []*net.UDPAddr, serverPubKey string) (*net.UDPAddr, error) {
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no addresses to send to")
	}
	var lastErr error
	for _, addr := range addrs {
		if err := m.sendHolePunch(addr, serverPubKey); err != nil {
			logger.Debug("Hole punch to %s failed, trying next address: %v", addr, err)
			lastErr = err
			continue
		}
		return addr, nil
	}
	return nil, lastErr
}

func (m *Manager) sendHolePunch(remoteAddr *net.UDPAddr, serverPubKey string) error {
	m.mu.Lock()
	token := m.token
	ID := m.ID
	m.mu.Unlock()

	if serverPubKey == "" || token == "" {
		return fmt.Errorf("server public key or OLM token is empty")
	}

	var payload interface{}
	if m.clientType == "newt" {
		payload = struct {
			ID        string `json:"newtId"`
			Token     string `json:"token"`
			PublicKey string `json:"publicKey"`
		}{
			ID:        ID,
			Token:     token,
			PublicKey: m.publicKey,
		}
	} else {
		payload = struct {
			ID        string `json:"olmId"`
			Token     string `json:"token"`
			PublicKey string `json:"publicKey"`
		}{
			ID:        ID,
			Token:     token,
			PublicKey: m.publicKey,
		}
	}

	// Convert payload to JSON
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal payload: %w", err)
	}

	// Encrypt the payload using the server's WireGuard public key
	encryptedPayload, err := encryptPayload(payloadBytes, serverPubKey)
	if err != nil {
		return fmt.Errorf("failed to encrypt payload: %w", err)
	}

	jsonData, err := json.Marshal(encryptedPayload)
	if err != nil {
		return fmt.Errorf("failed to marshal encrypted payload: %w", err)
	}

	_, err = m.sharedBind.WriteToUDP(jsonData, remoteAddr)
	if err != nil {
		return fmt.Errorf("failed to write to UDP: %w", err)
	}

	logger.Debug("Sent UDP hole punch to %s: %s", remoteAddr.String(), string(jsonData))

	return nil
}

// encryptPayload encrypts the payload using ChaCha20-Poly1305 AEAD with X25519 key exchange
func encryptPayload(payload []byte, serverPublicKey string) (interface{}, error) {
	// Generate an ephemeral keypair for this message
	ephemeralPrivateKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, fmt.Errorf("failed to generate ephemeral private key: %v", err)
	}
	ephemeralPublicKey := ephemeralPrivateKey.PublicKey()

	// Parse the server's public key
	serverPubKey, err := wgtypes.ParseKey(serverPublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to parse server public key: %v", err)
	}

	// Use X25519 for key exchange
	var ephPrivKeyFixed [32]byte
	copy(ephPrivKeyFixed[:], ephemeralPrivateKey[:])

	// Perform X25519 key exchange
	sharedSecret, err := curve25519.X25519(ephPrivKeyFixed[:], serverPubKey[:])
	if err != nil {
		return nil, fmt.Errorf("failed to perform X25519 key exchange: %v", err)
	}

	// Create an AEAD cipher using the shared secret
	aead, err := chacha20poly1305.New(sharedSecret)
	if err != nil {
		return nil, fmt.Errorf("failed to create AEAD cipher: %v", err)
	}

	// Generate a random nonce
	nonce := make([]byte, aead.NonceSize())
	if _, err := mrand.Read(nonce); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %v", err)
	}

	// Encrypt the payload
	ciphertext := aead.Seal(nil, nonce, payload, nil)

	// Prepare the final encrypted message
	encryptedMsg := struct {
		EphemeralPublicKey string `json:"ephemeralPublicKey"`
		Nonce              []byte `json:"nonce"`
		Ciphertext         []byte `json:"ciphertext"`
	}{
		EphemeralPublicKey: ephemeralPublicKey.String(),
		Nonce:              nonce,
		Ciphertext:         ciphertext,
	}

	return encryptedMsg, nil
}
