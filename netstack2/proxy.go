package netstack2

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fosrl/newt/logger"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	// udpAccessSessionTimeout is how long a UDP access session stays alive without traffic
	// before being considered ended by the access logger
	udpAccessSessionTimeout = 120 * time.Second
)

// PortRange represents an allowed range of ports (inclusive) with optional protocol filtering
// Protocol can be "tcp", "udp", or "" (empty string means both protocols)
type PortRange struct {
	Min      uint16
	Max      uint16
	Protocol string // "tcp", "udp", or "" for both
}

// SubnetRule represents a subnet with optional port restrictions and source address
// When RewriteTo is set, DNAT (Destination Network Address Translation) is performed:
//   - Incoming packets: destination IP is rewritten to the resolved RewriteTo address
//   - Outgoing packets: source IP is rewritten back to the original destination
//
// RewriteTo can be:
//   - An IP address with CIDR notation (e.g., "192.168.1.1/32")
//   - A prefix the same size as DestPrefix (e.g., "192.168.1.0/24" for a
//     192.168.100.0/24 CIDR alias), which maps each destination host-for-host
//   - A domain name (e.g., "example.com") which will be resolved at request time
//
// This allows transparent proxying where traffic appears to come from the rewritten address
type SubnetRule struct {
	SourcePrefix netip.Prefix // Source IP prefix (who is sending)
	DestPrefix   netip.Prefix // Destination IP prefix (where it's going)
	DisableIcmp  bool         // If true, ICMP traffic is blocked for this subnet
	RewriteTo    string       // Optional rewrite address for DNAT - can be IP/CIDR or domain name
	PortRanges   []PortRange  // empty slice means all ports allowed
	ResourceId   int          // Optional resource ID from the server for access logging

	// HTTP proxy configuration (optional).
	// When Protocol is non-empty the TCP connection is handled by HTTPHandler
	// instead of the raw TCP forwarder.
	Protocol    string       // "", "http", or "https" — controls the incoming (client-facing) protocol
	HTTPTargets []HTTPTarget // downstream services to proxy requests to
	TLSCert     string       // PEM-encoded certificate for incoming HTTPS termination
	TLSKey      string       // PEM-encoded private key for incoming HTTPS termination
}

// GetAllRules returns a copy of all subnet rules
func (sl *SubnetLookup) GetAllRules() []SubnetRule {
	sl.mu.RLock()
	defer sl.mu.RUnlock()

	var rules []SubnetRule
	for _, destTriePtr := range sl.sourceTrie.All() {
		if destTriePtr == nil {
			continue
		}
		for _, rule := range destTriePtr.rules {
			rules = append(rules, *rule)
		}
	}
	return rules
}

// connKey uniquely identifies a connection for NAT tracking
type connKey struct {
	src   netip.AddrPort
	dst   netip.AddrPort
	proto uint8
}

// reverseConnKey uniquely identifies a connection for reverse NAT lookup (reply
// direction), which allows O(1) lookup of NAT entries for reply packets
type reverseConnKey struct {
	rewrittenTo netip.AddrPort // The address we rewrote to, with the original destination port (source of replies)
	originalSrc netip.AddrPort // Original source (destination of replies)
	proto       uint8
}

// destKey identifies a destination for handler lookups (without source port since it may change)
type destKey struct {
	src   netip.Addr
	dst   netip.AddrPort
	proto uint8
}

// destKeyFromStrings is destKey for the handlers, which have the addresses as
// strings.
func destKeyFromStrings(srcIP, dstIP string, dstPort uint16, proto uint8) destKey {
	src, _ := netip.ParseAddr(srcIP)
	dst, _ := netip.ParseAddr(dstIP)
	return destKey{src: src.Unmap(), dst: netip.AddrPortFrom(dst.Unmap(), dstPort), proto: proto}
}

// natState tracks NAT translation state for reverse translation
type natState struct {
	originalDst netip.Addr // Original destination before DNAT
	rewrittenTo netip.Addr // The address we rewrote to
}

// ProxyHandler handles packet injection and extraction for promiscuous mode
type ProxyHandler struct {
	proxyStack        *stack.Stack
	proxyEp           *outboundEndpoint
	outbound          *outboundQueue // where proxyEp and ICMP replies go
	tcpHandler        *TCPHandler
	udpHandler        *UDPHandler
	icmpHandler       *ICMPHandler
	httpHandler       *HTTPHandler
	subnetLookup      *SubnetLookup
	natTable          map[connKey]*natState
	reverseNatTable   map[reverseConnKey]*natState // Reverse lookup map for O(1) reply packet NAT
	destRewriteTable  map[destKey]netip.Addr       // Maps original dest to rewritten dest for handler lookups
	resourceTable     map[destKey]int              // Maps connection key to resource ID for access logging
	natMu             sync.RWMutex
	enabled           bool
	accessLogger      *AccessLogger      // Access logger for tracking sessions
	httpRequestLogger *HTTPRequestLogger // HTTP request logger for proxied HTTP/HTTPS requests
	blocked           atomic.Bool        // when true, all new connections are dropped

	// localAddrs are the addresses owned by the main netstack (the tunnel IP).
	// Traffic addressed to them terminates on the main stack (wgtester, SSH,
	// ...) and must never be proxied out to the host network, even when a
	// catch-all rule such as an exit node's 0.0.0.0/0 would otherwise match it.
	// Written once during setup, before any packet is processed.
	localAddrs map[netip.Addr]struct{}
}

// ProxyHandlerOptions configures the proxy handler
type ProxyHandlerOptions struct {
	EnableTCP  bool
	EnableUDP  bool
	EnableICMP bool
	MTU        int
	// EnableRACK turns gVisor's RACK loss detection back on in the proxy's
	// stack; see configureTCP.
	EnableRACK bool
	// outbound is where packets for the tunnel go. The handler makes a queue
	// of its own without it.
	outbound *outboundQueue
}

// NewProxyHandler creates a new proxy handler for promiscuous mode
func NewProxyHandler(options ProxyHandlerOptions) (*ProxyHandler, error) {
	if !options.EnableTCP && !options.EnableUDP && !options.EnableICMP {
		return nil, nil // No proxy needed
	}

	if options.outbound == nil {
		options.outbound = newOutboundQueue()
	}
	handler := &ProxyHandler{
		enabled:          true,
		subnetLookup:     NewSubnetLookup(),
		natTable:         make(map[connKey]*natState),
		reverseNatTable:  make(map[reverseConnKey]*natState),
		destRewriteTable: make(map[destKey]netip.Addr),
		resourceTable:    make(map[destKey]int),
		accessLogger:     NewAccessLogger(udpAccessSessionTimeout),
		outbound:         options.outbound,
		proxyEp:          newOutboundEndpoint(options.outbound, uint32(options.MTU), true),
		proxyStack: stack.New(stack.Options{
			NetworkProtocols: []stack.NetworkProtocolFactory{
				ipv4.NewProtocol,
				ipv6.NewProtocol,
			},
			TransportProtocols: []stack.TransportProtocolFactory{
				tcp.NewProtocol,
				udp.NewProtocol,
				icmp.NewProtocol4,
				icmp.NewProtocol6,
			},
		}),
	}
	if err := configureTCP(handler.proxyStack, options.EnableRACK); err != nil {
		return nil, err
	}

	// Initialize TCP handler if enabled. The HTTP handler piggybacks on the
	// TCP forwarder — TCPHandler.handleTCPConn checks the subnet rule for
	// ports 80/443 and routes matching connections to the HTTP handler, so
	// the HTTP handler is always initialised alongside TCP.
	if options.EnableTCP {
		handler.tcpHandler = NewTCPHandler(handler.proxyStack, handler)
		if err := handler.tcpHandler.InstallTCPHandler(); err != nil {
			return nil, fmt.Errorf("failed to install TCP handler: %v", err)
		}

		handler.httpHandler = NewHTTPHandler(handler.proxyStack, handler)
		if err := handler.httpHandler.Start(); err != nil {
			return nil, fmt.Errorf("failed to start HTTP handler: %v", err)
		}

		handler.httpRequestLogger = NewHTTPRequestLogger()
		handler.httpHandler.SetRequestLogger(handler.httpRequestLogger)
		logger.Debug("ProxyHandler: HTTP handler enabled")
	}

	// Initialize UDP handler if enabled
	if options.EnableUDP {
		handler.udpHandler = NewUDPHandler(handler.proxyStack, handler)
		if err := handler.udpHandler.InstallUDPHandler(); err != nil {
			return nil, fmt.Errorf("failed to install UDP handler: %v", err)
		}
	}

	// Initialize ICMP handler if enabled
	if options.EnableICMP {
		handler.icmpHandler = NewICMPHandler(handler.proxyStack, handler)
		if err := handler.icmpHandler.InstallICMPHandler(); err != nil {
			return nil, fmt.Errorf("failed to install ICMP handler: %v", err)
		}
		logger.Debug("ProxyHandler: ICMP handler enabled")
	}

	// // Example 1: Add a rule with no port restrictions (all ports allowed)
	// // This accepts all traffic FROM 10.0.0.0/24 TO 10.20.20.0/24
	// sourceSubnet := netip.MustParsePrefix("10.0.0.0/24")
	// destSubnet := netip.MustParsePrefix("10.20.20.0/24")
	// handler.AddSubnetRule(sourceSubnet, destSubnet, nil)

	// // Example 2: Add a rule with specific port ranges
	// // This accepts traffic FROM 10.0.0.5/32 TO 10.20.21.21/32 only on ports 80, 443, and 8000-9000
	// sourceIP := netip.MustParsePrefix("10.0.0.5/32")
	// destIP := netip.MustParsePrefix("10.20.21.21/32")
	// handler.AddSubnetRule(sourceIP, destIP, []PortRange{
	// 	{Min: 80, Max: 80},
	// 	{Min: 443, Max: 443},
	// 	{Min: 8000, Max: 9000},
	// })

	return handler, nil
}

// AddSubnetRule adds a subnet rule to the proxy handler.
// HTTP proxy behaviour is configured via rule.Protocol, rule.HTTPTargets,
// rule.TLSCert, and rule.TLSKey; leave Protocol empty for raw TCP/UDP.
func (p *ProxyHandler) AddSubnetRule(rule SubnetRule) {
	if p == nil || !p.enabled {
		return
	}
	p.subnetLookup.AddSubnet(rule)
}

// SetBlocked enables or disables connection blocking on this proxy handler.
// When enabled, all new TCP/UDP connections from the tunnel are dropped immediately.
func (p *ProxyHandler) SetBlocked(v bool) {
	if p == nil {
		return
	}
	p.blocked.Store(v)
	if v {
		logger.Debug("ProxyHandler: connection blocking enabled")
	} else {
		logger.Debug("ProxyHandler: connection blocking disabled")
	}
}

// IsBlocked returns true if connection blocking is currently enabled.
func (p *ProxyHandler) IsBlocked() bool {
	if p == nil {
		return false
	}
	return p.blocked.Load()
}

// RemoveSubnetRule removes a subnet from the proxy handler
func (p *ProxyHandler) RemoveSubnetRule(sourcePrefix, destPrefix netip.Prefix, resourceId int) {
	if p == nil || !p.enabled {
		return
	}
	p.subnetLookup.RemoveSubnet(sourcePrefix, destPrefix, resourceId)
}

// ReplaceAllSubnetRules atomically replaces the full set of subnet rules.
// Intended for full-state syncs where the desired rule set is authoritative,
// so any stale rule is guaranteed to be cleared even if its key
// (SourcePrefix, DestPrefix) matches a still-desired rule but its contents
// (e.g. RewriteTo) have changed.
func (p *ProxyHandler) ReplaceAllSubnetRules(rules []SubnetRule) {
	if p == nil || !p.enabled {
		return
	}
	p.subnetLookup.ReplaceAll(rules)
}

// ReplaceClientIdentities replaces the full set of client identities used by
// the HTTP handler to set Remote-* headers.
func (p *ProxyHandler) ReplaceClientIdentities(ids []ClientIdentity) {
	if p == nil || !p.enabled || p.httpHandler == nil {
		return
	}
	p.httpHandler.ReplaceClientIdentities(ids)
}

// AddClientIdentities adds or overwrites client identities used by the HTTP
// handler to set Remote-* headers.
func (p *ProxyHandler) AddClientIdentities(ids []ClientIdentity) {
	if p == nil || !p.enabled || p.httpHandler == nil {
		return
	}
	p.httpHandler.AddClientIdentities(ids)
}

// GetAllRules returns all subnet rules from the proxy handler
func (p *ProxyHandler) GetAllRules() []SubnetRule {
	if p == nil || !p.enabled {
		return nil
	}
	return p.subnetLookup.GetAllRules()
}

// LookupResourceId looks up the resource ID for a connection
// Returns 0 if no resource ID is associated with this connection
func (p *ProxyHandler) LookupResourceId(srcIP, dstIP string, dstPort uint16, proto uint8) int {
	if p == nil || !p.enabled {
		return 0
	}

	key := destKeyFromStrings(srcIP, dstIP, dstPort, proto)

	p.natMu.RLock()
	defer p.natMu.RUnlock()

	return p.resourceTable[key]
}

// GetAccessLogger returns the access logger for session tracking
func (p *ProxyHandler) GetAccessLogger() *AccessLogger {
	if p == nil {
		return nil
	}
	return p.accessLogger
}

// SetAccessLogSender configures the function used to send compressed access log
// batches to the server. This should be called once the websocket client is available.
func (p *ProxyHandler) SetAccessLogSender(fn SendFunc) {
	if p == nil || !p.enabled || p.accessLogger == nil {
		return
	}
	p.accessLogger.SetSendFunc(fn)
}

// GetHTTPRequestLogger returns the HTTP request logger.
func (p *ProxyHandler) GetHTTPRequestLogger() *HTTPRequestLogger {
	if p == nil {
		return nil
	}
	return p.httpRequestLogger
}

// SetHTTPRequestLogSender configures the function used to send compressed HTTP
// request log batches to the server. This should be called once the websocket
// client is available.
func (p *ProxyHandler) SetHTTPRequestLogSender(fn SendFunc) {
	if p == nil || !p.enabled || p.httpRequestLogger == nil {
		return
	}
	p.httpRequestLogger.SetSendFunc(fn)
}

// releaseConnectionState removes the per-connection NAT state for a single
// (srcIP, srcPort, dstIP, dstPort, proto) tuple. Callers must only invoke
// this once that exact connection has fully closed (both directions torn
// down), since a new connection can never be accepted on the same 5-tuple
// before then.
//
// This intentionally does NOT touch destRewriteTable/resourceTable: those
// are keyed without srcPort (destKey), so they are shared across every
// concurrent connection from the same source to the same destination
// service. They don't need connection-scoped cleanup - each new connection's
// first packet already refreshes them via HandleIncomingPacket - and
// deleting them here on a single connection's close could break other
// connections still in flight to the same destination.
func (p *ProxyHandler) releaseConnectionState(srcIP string, srcPort uint16, dstIP string, dstPort uint16, proto uint8) {
	if p == nil || !p.enabled {
		return
	}

	d := destKeyFromStrings(srcIP, dstIP, dstPort, proto)
	key := connKey{src: netip.AddrPortFrom(d.src, srcPort), dst: d.dst, proto: proto}

	p.natMu.Lock()
	defer p.natMu.Unlock()

	entry, ok := p.natTable[key]
	if !ok {
		return
	}
	delete(p.natTable, key)

	delete(p.reverseNatTable, reverseConnKey{
		rewrittenTo: netip.AddrPortFrom(entry.rewrittenTo, dstPort),
		originalSrc: key.src,
		proto:       proto,
	})
}

// LookupDestinationRewrite looks up the rewritten destination for a connection
// This is used by TCP/UDP handlers to find the actual target address
func (p *ProxyHandler) LookupDestinationRewrite(srcIP, dstIP string, dstPort uint16, proto uint8) (netip.Addr, bool) {
	if p == nil || !p.enabled {
		return netip.Addr{}, false
	}

	key := destKeyFromStrings(srcIP, dstIP, dstPort, proto)

	p.natMu.RLock()
	defer p.natMu.RUnlock()

	addr, ok := p.destRewriteTable[key]
	return addr, ok
}

// mapPrefixAddress translates dst from the from prefix into the to prefix,
// keeping dst's host bits: with from 192.168.100.0/24 and to 192.168.1.0/24,
// 192.168.100.37 maps to 192.168.1.37. It only applies when both prefixes
// are the same family and size, are not single hosts, and from contains dst.
func mapPrefixAddress(dst netip.Addr, from, to netip.Prefix) (netip.Addr, bool) {
	dst = dst.Unmap()
	from = from.Masked()
	to = to.Masked()

	if !from.IsValid() || !to.IsValid() || !dst.IsValid() {
		return netip.Addr{}, false
	}
	if from.Addr().BitLen() != to.Addr().BitLen() || from.Bits() != to.Bits() {
		return netip.Addr{}, false
	}
	if to.Bits() >= to.Addr().BitLen() || !from.Contains(dst) {
		return netip.Addr{}, false
	}

	dstBytes := dst.AsSlice()
	toBytes := to.Addr().AsSlice()
	bits := to.Bits()
	for i := range toBytes {
		networkBits := bits - i*8
		var mask byte
		switch {
		case networkBits >= 8:
			mask = 0xff
		case networkBits <= 0:
			mask = 0x00
		default:
			mask = byte(0xff << (8 - networkBits))
		}
		toBytes[i] = (toBytes[i] & mask) | (dstBytes[i] &^ mask)
	}

	mapped, ok := netip.AddrFromSlice(toBytes)
	return mapped, ok
}

// resolveRewriteAddress resolves a rule's RewriteTo for a packet sent to dst.
// RewriteTo can be:
//   - A prefix the same size as the rule's DestPrefix (e.g. "192.168.1.0/24"
//     for a 192.168.100.0/24 CIDR alias): dst is mapped host-for-host into it
//   - Any other IP with CIDR notation (e.g., "192.168.1.1/32") - returns the IP directly
//   - A plain IP address (e.g., "192.168.1.1") - returns the IP directly
//   - A domain name (e.g., "example.com") - performs DNS lookup
func (p *ProxyHandler) resolveRewriteAddress(rule *SubnetRule, dst netip.Addr) (netip.Addr, error) {
	rewriteTo := rule.RewriteTo
	logger.Debug("Resolving rewrite address: %s", rewriteTo)

	// First, try to parse as a CIDR prefix (e.g., "192.168.1.1/32")
	if prefix, err := netip.ParsePrefix(rewriteTo); err == nil {
		if mapped, ok := mapPrefixAddress(dst, rule.DestPrefix, prefix); ok {
			return mapped, nil
		}
		return prefix.Addr(), nil
	}

	// Try to parse as a plain IP address (e.g., "192.168.1.1")
	if addr, err := netip.ParseAddr(rewriteTo); err == nil {
		return addr, nil
	}

	// Not an IP address, treat as domain name - perform DNS lookup
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", rewriteTo)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("failed to resolve domain %s: %w", rewriteTo, err)
	}

	addr, ok := pickRewriteAddress(addrs, dst)
	if !ok {
		return netip.Addr{}, fmt.Errorf("no IP addresses found for domain %s", rewriteTo)
	}
	logger.Debug("Resolved %s to %s", rewriteTo, addr)
	return addr, nil
}

// pickRewriteAddress picks which of a domain's addresses to send a packet
// addressed to dst to. An address of dst's own family comes first, since
// only that one can be written into the packet; failing that, the first
// address of the other family is used, and the TCP/UDP/ICMP handlers dial it
// from the rewrite table (an IPv4 alias for an IPv6-only host, or the other
// way round).
func pickRewriteAddress(addrs []netip.Addr, dst netip.Addr) (netip.Addr, bool) {
	var other netip.Addr
	for _, a := range addrs {
		a = a.Unmap()
		if !a.IsValid() {
			continue
		}
		if a.Is4() == dst.Unmap().Is4() {
			return a, true
		}
		if !other.IsValid() {
			other = a
		}
	}
	return other, other.IsValid()
}

// Initialize sets up the promiscuous NIC
func (p *ProxyHandler) Initialize() error {
	if p == nil || !p.enabled {
		return nil
	}

	// Create NIC with promiscuous mode
	tcpipErr := p.proxyStack.CreateNICWithOptions(1, p.proxyEp, stack.NICOptions{
		Disabled: false,
		QDisc:    nil,
	})
	if tcpipErr != nil {
		return fmt.Errorf("CreateNIC (proxy): %v", tcpipErr)
	}

	// Enable promiscuous mode - accepts packets for any destination IP
	if tcpipErr := p.proxyStack.SetPromiscuousMode(1, true); tcpipErr != nil {
		return fmt.Errorf("SetPromiscuousMode: %v", tcpipErr)
	}

	// Enable spoofing - allows sending packets from any source IP
	if tcpipErr := p.proxyStack.SetSpoofing(1, true); tcpipErr != nil {
		return fmt.Errorf("SetSpoofing: %v", tcpipErr)
	}

	// Add default routes, so replies can be sent to clients of either
	// address family
	p.proxyStack.AddRoute(tcpip.Route{
		Destination: header.IPv4EmptySubnet,
		NIC:         1,
	})
	p.proxyStack.AddRoute(tcpip.Route{
		Destination: header.IPv6EmptySubnet,
		NIC:         1,
	})

	return nil
}

// SetLocalAddresses registers the addresses owned by the main netstack so
// packets destined to them are left for the main stack instead of being proxied.
// Must be called before the device starts processing packets.
func (p *ProxyHandler) SetLocalAddresses(addrs []netip.Addr) {
	if p == nil {
		return
	}
	p.localAddrs = make(map[netip.Addr]struct{}, len(addrs))
	for _, addr := range addrs {
		p.localAddrs[addr.Unmap()] = struct{}{}
	}
}

// HandleIncomingPacket processes incoming packets and determines if they should
// be injected into the proxy stack
func (p *ProxyHandler) HandleIncomingPacket(packet []byte) bool {
	if p == nil || !p.enabled {
		return false
	}

	ip, ok := parseIPPacket(packet)
	if !ok {
		return false
	}
	srcAddr, dstAddr := ip.src, ip.dst

	// Traffic for our own tunnel IP (e.g. the olm connection-status probe to the
	// wgtester, or SSH) is served by the main stack. Without this, an exit node's
	// 0.0.0.0/0 (or ::/0) rule matches it and forwards it out to the host
	// network instead.
	if _, isLocal := p.localAddrs[dstAddr]; isLocal {
		return false
	}

	protocol := ip.protocol
	if ip.version == 6 {
		// Multicast and link-local traffic (neighbor discovery, router
		// solicitations, mDNS) belongs to the link between the client and
		// newt, never to a resource; an exit node's ::/0 rule must not
		// carry it out to the host network.
		if dstAddr.IsMulticast() || dstAddr.IsLinkLocalUnicast() || dstAddr.IsUnspecified() {
			return false
		}
		// Echo requests are the only ICMPv6 messages proxied. The rest
		// (errors, neighbor discovery) is never addressed to a resource.
		if protocol == header.ICMPv6ProtocolNumber {
			t := ip.transportHeader(packet, header.ICMPv6EchoMinimumSize)
			if t == nil || header.ICMPv6(t).Type() != header.ICMPv6EchoRequest {
				return false
			}
		}
	}

	// ICMP and protocols other than TCP and UDP have no ports, so they use
	// port 0, which only matches rules with no port restrictions.
	srcPort, dstPort := ip.ports(packet)
	if ip.isICMP() {
		logger.Debug("HandleIncomingPacket: ICMP packet from %s to %s", srcAddr, dstAddr)
	} else if protocol != header.TCPProtocolNumber && protocol != header.UDPProtocolNumber {
		logger.Debug("HandleIncomingPacket: Unknown protocol %d from %s to %s", protocol, srcAddr, dstAddr)
	}

	// Check if the source IP, destination IP, port, and protocol match any subnet rule
	matchedRule := p.subnetLookup.Match(srcAddr, dstAddr, dstPort, protocol)
	if matchedRule == nil {
		return false
	}

	debug := logger.Enabled(logger.DEBUG)
	if debug {
		logger.Debug("HandleIncomingPacket: Matched rule for %s -> %s (proto=%d, port=%d, resourceId=%d)",
			srcAddr, dstAddr, protocol, dstPort, matchedRule.ResourceId)
	}

	dst := netip.AddrPortFrom(dstAddr, dstPort)
	// Key for handler lookups (doesn't include srcPort for flexibility)
	dKey := destKey{src: srcAddr, dst: dst, proto: uint8(protocol)}
	// Store resource ID for access logging if present
	if matchedRule.ResourceId != 0 {
		p.setResourceId(dKey, matchedRule.ResourceId)
	}

	// Check if we need to perform DNAT
	if matchedRule.RewriteTo != "" {
		// Key using original destination to track the connection
		key := connKey{src: netip.AddrPortFrom(srcAddr, srcPort), dst: dst, proto: uint8(protocol)}

		// Check if we already have a NAT entry for this connection
		p.natMu.RLock()
		existingEntry, exists := p.natTable[key]
		p.natMu.RUnlock()

		var newDst netip.Addr
		if exists {
			// Use the previously resolved address for this connection
			newDst = existingEntry.rewrittenTo
		} else {
			// New connection - resolve the rewrite address
			var err error
			newDst, err = p.resolveRewriteAddress(matchedRule, dstAddr)
			if err != nil {
				// Failed to resolve, skip DNAT but still proxy the packet
				logger.Debug("Failed to resolve rewrite address: %v", err)
				return p.injectOrProxyEcho(packet, ip)
			}
			newDst = newDst.Unmap()

			// Store NAT state for this connection
			p.natMu.Lock()
			natEntry := &natState{
				originalDst: dstAddr,
				rewrittenTo: newDst,
			}
			p.natTable[key] = natEntry

			p.reverseNatTable[reverseConnKey{
				rewrittenTo: netip.AddrPortFrom(newDst, dstPort),
				originalSrc: key.src,
				proto:       key.proto,
			}] = natEntry

			// Store destination rewrite for handler lookups
			p.destRewriteTable[dKey] = newDst

			// Also store the resource ID under the rewritten destination key so that
			// TCP/UDP handlers can find it after DNAT (they see the post-NAT dst IP).
			if matchedRule.ResourceId != 0 {
				rewrittenKey := destKey{src: srcAddr, dst: netip.AddrPortFrom(newDst, dstPort), proto: key.proto}
				p.resourceTable[rewrittenKey] = matchedRule.ResourceId
			}
			p.natMu.Unlock()
			logger.Debug("New NAT entry for connection: %s -> %s", dstAddr, newDst)
		}

		// Check if target is loopback - if so, don't rewrite packet destination
		// as gVisor will drop martian packets. Instead, the handlers will use
		// destRewriteTable to find the actual target address.
		//
		// A target of the other address family (e.g. an IPv6 host behind an
		// IPv4 alias address) can't be written into the packet either; the
		// handlers dial it the same way, from the rewrite table.
		//
		// ICMP is left unrewritten as well: echo requests are terminated by
		// the ICMP handler, which builds the echo reply itself and never
		// passes through the reverse NAT in ReadOutgoingPacket. It has to
		// see the original destination so the reply is sent from the
		// address the client actually pinged, not from the DNAT target.
		if !newDst.IsLoopback() && newDst.Is4() == dstAddr.Is4() && !ip.isICMP() {
			rewritePacketAddress(packet, ip, newDst, false)
		}
	}

	return p.injectOrProxyEcho(packet, ip)
}

// injectOrProxyEcho injects a matched packet into the proxy stack, except an
// ICMPv6 echo request: gVisor answers every IPv6 echo request itself, before
// any transport handler sees it, so in promiscuous mode every IPv6 ping would
// succeed whether or not the target is up. Those are handed to the ICMP
// handler directly instead, which pings the real target like it does for
// IPv4.
func (p *ProxyHandler) injectOrProxyEcho(packet []byte, ip ipPacket) bool {
	if ip.version == 6 && ip.protocol == header.ICMPv6ProtocolNumber {
		if p.icmpHandler == nil {
			return false
		}
		t := ip.transportHeader(packet, header.ICMPv6EchoMinimumSize)
		if t == nil {
			return false
		}
		return p.icmpHandler.handleICMPv6Echo(ip.src, ip.dst, header.ICMPv6(t))
	}

	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(packet),
	})
	p.proxyEp.InjectInbound(ip.networkProtocol(), pkb)
	// The stack clones anything it retains; release our reference.
	pkb.DecRef()
	return true
}

// setResourceId remembers the resource connections to key belong to.
func (p *ProxyHandler) setResourceId(key destKey, resourceId int) {
	p.natMu.RLock()
	current := p.resourceTable[key]
	p.natMu.RUnlock()
	if current == resourceId {
		return
	}
	p.natMu.Lock()
	p.resourceTable[key] = resourceId
	p.natMu.Unlock()
}

// translateOutgoing gives a packet from the proxy stack the source address the
// client sent its packets to, if that was rewritten.
func (p *ProxyHandler) translateOutgoing(packet []byte) {
	ip, ok := parseIPPacket(packet)
	// ICMP replies are built with the right addresses
	if !ok || ip.isICMP() {
		return
	}
	srcPort, dstPort := ip.ports(packet)
	p.natMu.RLock()
	entry := p.reverseNatTable[reverseConnKey{
		rewrittenTo: netip.AddrPortFrom(ip.src, srcPort),
		originalSrc: netip.AddrPortFrom(ip.dst, dstPort),
		proto:       uint8(ip.protocol),
	}]
	p.natMu.RUnlock()
	if entry != nil {
		rewritePacketAddress(packet, ip, entry.originalDst, true)
	}
}

// QueueICMPReply queues an ICMP reply packet to be sent back through the tunnel
func (p *ProxyHandler) QueueICMPReply(packet []byte) bool {
	if p == nil || !p.enabled {
		return false
	}
	if !p.outbound.push(outboundPacket{raw: packet}) {
		logger.Info("QueueICMPReply: tunnel closed or busy, dropping packet")
		return false
	}
	return true
}

// Close cleans up the proxy handler resources
func (p *ProxyHandler) Close() error {
	if p == nil || !p.enabled {
		return nil
	}

	// Shut down access logger
	if p.accessLogger != nil {
		p.accessLogger.Close()
	}

	// Shut down HTTP request logger
	if p.httpRequestLogger != nil {
		p.httpRequestLogger.Close()
	}

	// Shut down HTTP handler
	if p.httpHandler != nil {
		p.httpHandler.Close()
	}

	p.outbound.close()

	if p.proxyStack != nil {
		p.proxyStack.RemoveNIC(1)
		p.proxyStack.Close()
	}

	if p.proxyEp != nil {
		p.proxyEp.Close()
	}

	return nil
}
