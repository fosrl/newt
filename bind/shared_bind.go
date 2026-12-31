//go:build !js

package bind

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/nat64"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	wgConn "golang.zx2c4.com/wireguard/conn"
)

// Magic packet constants for connection testing
// These packets are intercepted by SharedBind and responded to directly,
// without being passed to the WireGuard device.
var (
	// MagicTestRequest is the prefix for a test request packet
	// Format: PANGOLIN_TEST_REQ + 8 bytes of random data (for echo)
	MagicTestRequest = []byte("PANGOLIN_TEST_REQ")

	// MagicTestResponse is the prefix for a test response packet
	// Format: PANGOLIN_TEST_RSP + 8 bytes echoed from request
	MagicTestResponse = []byte("PANGOLIN_TEST_RSP")

	// ReflectRequest is the prefix of a request asking gerbil which address
	// it sees this socket at. It is shaped like a hole punch with an invalid
	// key, which gerbils that don't know it drop silently.
	ReflectRequest = []byte(`{"ephemeralPublicKey":"reflect",`)

	// ReflectResponse is the prefix of gerbil's reply
	// Format: PANGOLIN_ADDR_RSP + 8 bytes echoed from request + ip:port
	ReflectResponse = []byte("PANGOLIN_ADDR_RSP")
)

const (
	// MagicPacketDataLen is the length of random data included in test packets
	MagicPacketDataLen = 8

	// MagicTestRequestLen is the total length of a test request packet
	MagicTestRequestLen = 17 + MagicPacketDataLen // len("PANGOLIN_TEST_REQ") + 8

	// MagicTestResponseLen is the total length of a test response packet
	MagicTestResponseLen = 17 + MagicPacketDataLen // len("PANGOLIN_TEST_RSP") + 8
)

// PacketSource identifies where a packet came from
type PacketSource uint8

const (
	SourceSocket   PacketSource = iota // From physical UDP socket (hole-punched clients)
	SourceNetstack                     // From netstack (relay through main tunnel)
)

// SourceAwareEndpoint wraps an endpoint with source information
type SourceAwareEndpoint struct {
	wgConn.Endpoint
	source PacketSource
}

// GetSource returns the source of this endpoint
func (e *SourceAwareEndpoint) GetSource() PacketSource {
	return e.source
}

// injectedPacket represents a packet injected into the SharedBind from an internal source
type injectedPacket struct {
	data     []byte
	endpoint wgConn.Endpoint
}

// Endpoint represents a network endpoint for the SharedBind
type Endpoint struct {
	AddrPort netip.AddrPort
}

// ClearSrc implements the wgConn.Endpoint interface
func (e *Endpoint) ClearSrc() {}

// DstIP implements the wgConn.Endpoint interface
func (e *Endpoint) DstIP() netip.Addr {
	return e.AddrPort.Addr()
}

// SrcIP implements the wgConn.Endpoint interface
func (e *Endpoint) SrcIP() netip.Addr {
	return netip.Addr{}
}

// DstToBytes implements the wgConn.Endpoint interface
func (e *Endpoint) DstToBytes() []byte {
	b, _ := e.AddrPort.MarshalBinary()
	return b
}

// DstToString implements the wgConn.Endpoint interface
func (e *Endpoint) DstToString() string {
	return e.AddrPort.String()
}

// SrcToString implements the wgConn.Endpoint interface
func (e *Endpoint) SrcToString() string {
	return ""
}

// SeparateIPv6Socket is whether a SharedBind needs a socket for each address family
// (see SetIPv6Conn) instead of a dual-stack one. On Windows, an adapter of another
// VPN can make Windows pick its IPv6 address as the source of packets a dual-stack
// socket sends to an IPv4 address, and then reject them with WSAEINVAL. See
// https://github.com/fosrl/olm/issues/134. wireguard-go has two sockets as well.
const SeparateIPv6Socket = runtime.GOOS == "windows"

// AddIPv6Socket opens the separate IPv6 socket on the bind's port, where the system
// needs one. prepare, if not nil, is called with it before anything is sent. IPv4 works
// without this socket, so a failure (the host may have IPv6 turned off) is only logged.
func (b *SharedBind) AddIPv6Socket(prepare func(*net.UDPConn)) {
	if !SeparateIPv6Socket {
		return
	}
	conn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified, Port: int(b.GetPort())})
	if err != nil {
		logger.Warn("Continuing without IPv6, could not open a UDP socket for it: %v", err)
		return
	}
	if prepare != nil {
		prepare(conn)
	}
	if err := b.SetIPv6Conn(conn); err != nil {
		_ = conn.Close()
		logger.Warn("Continuing without IPv6: %v", err)
	}
}

// SharedBind is a thread-safe UDP bind that can be shared between WireGuard
// and hole punch senders. It wraps a single UDP connection and implements
// reference counting to prevent premature closure.
// It also supports receiving packets from a netstack and routing responses
// back through the appropriate source.
type SharedBind struct {
	mu sync.RWMutex

	// The underlying UDP connection (for hole-punched clients)
	udpConn *net.UDPConn

	// The socket for IPv6 where udpConn is IPv4-only, otherwise nil. See
	// SeparateIPv6Socket.
	udpConn6  *net.UDPConn
	readsIPv6 bool // Open returned a receive function for udpConn6

	// IPv4 and IPv6 packet connections for advanced features
	ipv4PC *ipv4.PacketConn
	ipv6PC *ipv6.PacketConn

	// Reference counting to prevent closing while in use
	refCount atomic.Int32
	closed   atomic.Bool

	// Channels for receiving data
	recvFuncs []wgConn.ReceiveFunc

	// Port binding information
	port uint16

	// Channel for packets from netstack (from direct relay) - larger buffer for throughput
	netstackPackets chan injectedPacket

	// Netstack connection for sending responses back through the tunnel
	// Using atomic.Pointer for lock-free access in hot path
	netstackConn atomic.Pointer[net.PacketConn]

	// Track which endpoints came from netstack (key: netip.AddrPort, value: struct{})
	// Using netip.AddrPort directly as key is more efficient than string
	netstackEndpoints sync.Map

	// Pre-allocated message buffers for batch operations (Linux only)
	ipv4Msgs []ipv4.Message

	// Segmentation offload, see offload_linux.go
	txOffload atomic.Bool
	rxOffload atomic.Bool

	// Shutdown signal for receive goroutines
	closeChan chan struct{}

	// Callback for magic test responses (used for holepunch testing)
	magicResponseCallback atomic.Pointer[func(addr netip.AddrPort, echoData []byte)]

	// Callback for gerbil's replies to a ReflectRequest
	reflectCallback atomic.Pointer[ReflectCallback]

	// relays holds the destinations reached over something other than the UDP
	// socket (see SetRelay). Replaced as a whole, so Send can read it without
	// a lock; nil when there are none.
	relays   atomic.Pointer[map[netip.AddrPort]PacketSender]
	relaysMu sync.Mutex // held while replacing relays

	// Rebinding state - used to keep receive goroutines alive during socket transition
	rebinding     bool       // true when socket is being replaced
	rebindingCond *sync.Cond // signaled when rebind completes
}

// MagicResponseCallback is the function signature for magic packet response callbacks
type MagicResponseCallback func(addr netip.AddrPort, echoData []byte)

// ReflectCallback receives gerbil's reply to a ReflectRequest: the gerbil address
// it came from, the echoed id and the ip:port gerbil saw. It runs on the receive
// path, so it must not block.
type ReflectCallback func(from netip.AddrPort, id []byte, seen string)

// SetReflectCallback sets the function that receives replies to a ReflectRequest.
func (b *SharedBind) SetReflectCallback(callback ReflectCallback) {
	b.reflectCallback.Store(&callback)
}

// SupportsIPv6 reports whether the socket can send and receive IPv6.
func (b *SharedBind) SupportsIPv6() bool {
	if b.GetIPv6Conn() != nil {
		return true
	}
	conn := b.GetUDPConn()
	if conn == nil {
		return false
	}
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	return ok && addr.IP.To4() == nil
}

// New creates a new SharedBind from an existing UDP connection.
// The SharedBind takes ownership of the connection and will close it
// when all references are released.
func New(udpConn *net.UDPConn) (*SharedBind, error) {
	if udpConn == nil {
		return nil, fmt.Errorf("udpConn cannot be nil")
	}

	bind := &SharedBind{
		udpConn:         udpConn,
		netstackPackets: make(chan injectedPacket, 1024), // Larger buffer for better throughput
		closeChan:       make(chan struct{}),
	}

	// Initialize the rebinding condition variable
	bind.rebindingCond = sync.NewCond(&bind.mu)

	// Initialize reference count to 1 (the creator holds the first reference)
	bind.refCount.Store(1)

	// Get the local port
	if addr, ok := udpConn.LocalAddr().(*net.UDPAddr); ok {
		bind.port = uint16(addr.Port)
	}

	return bind, nil
}

// SetNetstackConn sets the netstack connection for receiving/sending packets through the tunnel.
// This connection is used for relay traffic that should go back through the main tunnel.
func (b *SharedBind) SetNetstackConn(conn net.PacketConn) {
	b.netstackConn.Store(&conn)
}

// GetNetstackConn returns the netstack connection if set
func (b *SharedBind) GetNetstackConn() net.PacketConn {
	ptr := b.netstackConn.Load()
	if ptr == nil {
		return nil
	}
	return *ptr
}

// InjectPacket allows injecting a packet directly into the SharedBind's receive path.
// This is used for direct relay from netstack without going through the host network.
// The fromAddr should be the address the packet appears to come from.
func (b *SharedBind) InjectPacket(data []byte, fromAddr netip.AddrPort) error {
	if b.closed.Load() {
		return net.ErrClosed
	}

	// Unmap IPv4-in-IPv6 addresses to ensure consistency with parsed endpoints
	if fromAddr.Addr().Is4In6() {
		fromAddr = netip.AddrPortFrom(fromAddr.Addr().Unmap(), fromAddr.Port())
	}

	// Track this endpoint as coming from netstack so responses go back the same way
	// Use AddrPort directly as key (more efficient than string)
	b.netstackEndpoints.Store(fromAddr, struct{}{})

	// Make a copy of the data to avoid issues with buffer reuse
	dataCopy := make([]byte, len(data))
	copy(dataCopy, data)

	select {
	case b.netstackPackets <- injectedPacket{
		data:     dataCopy,
		endpoint: &wgConn.StdNetEndpoint{AddrPort: fromAddr},
	}:
		return nil
	case <-b.closeChan:
		return net.ErrClosed
	default:
		// Channel full, drop the packet
		return fmt.Errorf("netstack packet buffer full")
	}
}

// PacketSender takes packets for a destination. It must not keep the packet or
// block.
type PacketSender interface {
	SendPacket(packet []byte)
}

// SetRelay sends everything for addr, WireGuard and hole punches alike, through
// sender instead of the UDP socket. Used when the network blocks UDP to an exit
// node. Packets that come back are passed to InjectRelayPacket.
func (b *SharedBind) SetRelay(addr netip.AddrPort, sender PacketSender) {
	b.updateRelays(func(relays map[netip.AddrPort]PacketSender) {
		relays[netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())] = sender
	})
}

// ClearRelay goes back to the UDP socket for every address sent through sender.
func (b *SharedBind) ClearRelay(sender PacketSender) {
	b.updateRelays(func(relays map[netip.AddrPort]PacketSender) {
		maps.DeleteFunc(relays, func(_ netip.AddrPort, s PacketSender) bool { return s == sender })
	})
}

func (b *SharedBind) updateRelays(update func(map[netip.AddrPort]PacketSender)) {
	b.relaysMu.Lock()
	defer b.relaysMu.Unlock()
	relays := make(map[netip.AddrPort]PacketSender)
	if current := b.relays.Load(); current != nil {
		maps.Copy(relays, *current)
	}
	update(relays)
	if len(relays) == 0 {
		b.relays.Store(nil)
		return
	}
	b.relays.Store(&relays)
}

// relayFor returns what to send packets for addr through, or nil for the socket.
func (b *SharedBind) relayFor(addr netip.AddrPort) PacketSender {
	relays := b.relays.Load()
	if relays == nil {
		return nil
	}
	return (*relays)[netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())]
}

// InjectRelayPacket hands WireGuard a packet from a relay (see SetRelay) as if it
// had arrived on the UDP socket from fromAddr.
func (b *SharedBind) InjectRelayPacket(data []byte, fromAddr netip.AddrPort) {
	if b.closed.Load() {
		return
	}
	fromAddr = netip.AddrPortFrom(fromAddr.Addr().Unmap(), fromAddr.Port())
	select {
	case b.netstackPackets <- injectedPacket{
		data:     bytes.Clone(data),
		endpoint: &wgConn.StdNetEndpoint{AddrPort: fromAddr},
	}:
	default:
	}
}

// AddRef increments the reference count. Call this when sharing
// the bind with another component.
func (b *SharedBind) AddRef() {
	newCount := b.refCount.Add(1)
	// Optional: Add logging for debugging
	_ = newCount // Placeholder for potential logging
}

// Release decrements the reference count. When it reaches zero,
// the underlying UDP connection is closed.
func (b *SharedBind) Release() error {
	newCount := b.refCount.Add(-1)
	// Optional: Add logging for debugging
	_ = newCount // Placeholder for potential logging

	if newCount < 0 {
		// This should never happen with proper usage
		b.refCount.Store(0)
		return fmt.Errorf("SharedBind reference count went negative")
	}

	if newCount == 0 {
		return b.closeConnection()
	}

	return nil
}

// closeConnection actually closes the UDP connection
func (b *SharedBind) closeConnection() error {
	if !b.closed.CompareAndSwap(false, true) {
		// Already closed
		return nil
	}

	// Signal all goroutines to stop
	close(b.closeChan)

	b.mu.Lock()
	defer b.mu.Unlock()

	// Wake receive goroutines parked in rebindingCond.Wait (a CloseSocket
	// whose Rebind never came): they re-check b.closed and return
	// net.ErrClosed, so wireguard-go's Close does not hang on stopping.Wait.
	b.rebinding = false
	b.rebindingCond.Broadcast()

	var err error
	if b.udpConn != nil {
		err = b.udpConn.Close()
		b.udpConn = nil
	}
	if b.udpConn6 != nil {
		err = errors.Join(err, b.udpConn6.Close())
		b.udpConn6 = nil
	}

	b.ipv4PC = nil
	b.ipv6PC = nil

	// Clear netstack connection (but don't close it - it's managed externally)
	b.netstackConn.Store(nil)

	// Clear tracked netstack endpoints
	b.netstackEndpoints.Clear()

	return err
}

// ClearNetstackConn clears the netstack connection and tracked endpoints.
// Call this when stopping the relay.
func (b *SharedBind) ClearNetstackConn() {
	b.netstackConn.Store(nil)

	// Clear tracked netstack endpoints
	b.netstackEndpoints.Clear()
}

// GetUDPConn returns the underlying UDP connection.
// The caller must not close this connection directly.
func (b *SharedBind) GetUDPConn() *net.UDPConn {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.udpConn
}

// GetIPv6Conn returns the socket set with SetIPv6Conn, or nil if there is none.
// The caller must not close it.
func (b *SharedBind) GetIPv6Conn() *net.UDPConn {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.udpConn6
}

// SetIPv6Conn gives the bind a second socket, which must be IPv6-only and on the
// same port. IPv6 then goes through it and everything else through the first one. It
// replaces the one set before; nil only closes that one.
//
// WireGuard asks for the receive functions once, so the first call has to come
// before Open. Later ones, after a CloseSocket, may replace the socket.
func (b *SharedBind) SetIPv6Conn(conn *net.UDPConn) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed.Load() {
		return net.ErrClosed
	}
	if conn != nil && b.recvFuncs != nil && !b.readsIPv6 {
		return errors.New("the bind was opened without an IPv6 socket")
	}
	if b.udpConn6 != nil {
		b.udpConn6.Close()
	}
	b.udpConn6 = conn
	b.rebindingCond.Broadcast()
	return nil
}

// connFor returns the socket for packets to addr, nil while there is none.
func (b *SharedBind) connFor(addr netip.Addr) *net.UDPConn {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.udpConn6 != nil && addr.Is6() && !addr.Is4In6() {
		return b.udpConn6
	}
	return b.udpConn
}

// GetRefCount returns the current reference count (for debugging)
func (b *SharedBind) GetRefCount() int32 {
	return b.refCount.Load()
}

// IsClosed returns whether the bind is closed
func (b *SharedBind) IsClosed() bool {
	return b.closed.Load()
}

// GetPort returns the current UDP port the bind is using.
// This is useful when rebinding to try to reuse the same port.
func (b *SharedBind) GetPort() uint16 {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.port
}

// CloseSocket closes the underlying UDP connection to release the port, and the
// IPv6 one if there is one (set a new one with SetIPv6Conn),
// but keeps the SharedBind in a state where it can accept a new connection via Rebind.
// This allows the caller to close the old socket first, then bind a new socket
// to the same port before calling Rebind.
//
// Returns the port that was being used, so the caller can attempt to rebind to it.
// Sets the rebinding flag so receive goroutines will wait for the new socket
// instead of exiting.
func (b *SharedBind) CloseSocket() (uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed.Load() {
		return 0, fmt.Errorf("bind is closed")
	}

	port := b.port

	// Set rebinding flag BEFORE closing the socket so receive goroutines
	// know to wait instead of exit
	b.rebinding = true

	// Close the old connection to release the port
	if b.udpConn != nil {
		logger.Debug("Closing UDP connection to release port %d (rebinding)", port)
		b.udpConn.Close()
		b.udpConn = nil
	}
	if b.udpConn6 != nil {
		b.udpConn6.Close()
		b.udpConn6 = nil
	}

	return port, nil
}

// Rebind replaces the underlying UDP connection with a new one.
// This is necessary when network connectivity changes (e.g., WiFi to cellular
// transition on macOS/iOS) and the old socket becomes stale.
//
// The caller is responsible for creating the new UDP connection and passing it here.
// After rebind, the caller should trigger a hole punch to re-establish NAT mappings.
//
// Note: Call CloseSocket() first if you need to rebind to the same port, as the
// old socket must be closed before a new socket can bind to the same port.
func (b *SharedBind) Rebind(newConn *net.UDPConn) error {
	if newConn == nil {
		return fmt.Errorf("newConn cannot be nil")
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed.Load() {
		return fmt.Errorf("bind is closed")
	}

	// Close the old connection if it's still open
	// (it may have already been closed via CloseSocket)
	if b.udpConn != nil {
		logger.Debug("Closing old UDP connection during rebind")
		b.udpConn.Close()
	}

	// Set up the new connection
	b.udpConn = newConn
	b.setOffload(newConn)

	// Update packet connections for the new socket
	if runtime.GOOS == "linux" || runtime.GOOS == "android" {
		b.ipv4PC = ipv4.NewPacketConn(newConn)
		b.ipv6PC = ipv6.NewPacketConn(newConn)

		// Re-initialize message buffers for batch operations
		b.prepareBatches()
	} else {
		// For non-Linux platforms, still set up ipv4PC for consistency
		b.ipv4PC = ipv4.NewPacketConn(newConn)
		b.ipv6PC = ipv6.NewPacketConn(newConn)
	}

	// Update the port
	if addr, ok := newConn.LocalAddr().(*net.UDPAddr); ok {
		b.port = uint16(addr.Port)
		logger.Info("Rebound UDP socket to port %d", b.port)
	}

	// Clear the rebinding flag and wake up any waiting receive goroutines
	b.rebinding = false
	b.rebindingCond.Broadcast()

	logger.Debug("Rebind complete, signaled waiting receive goroutines")

	return nil
}

// SetMagicResponseCallback sets a callback function that will be called when
// a magic test response packet is received. This is used for holepunch testing.
// Pass nil to clear the callback.
func (b *SharedBind) SetMagicResponseCallback(callback MagicResponseCallback) {
	if callback == nil {
		b.magicResponseCallback.Store(nil)
	} else {
		// Convert to the function type the atomic.Pointer expects
		fn := func(addr netip.AddrPort, echoData []byte) {
			callback(addr, echoData)
		}
		b.magicResponseCallback.Store(&fn)
	}
}

// WriteToUDP writes data to a specific UDP address.
// This is thread-safe and can be used by hole punch senders.
func (b *SharedBind) WriteToUDP(data []byte, addr *net.UDPAddr) (int, error) {
	if b.closed.Load() {
		return 0, net.ErrClosed
	}

	conn := b.connFor(addr.AddrPort().Addr())
	if conn == nil {
		return 0, net.ErrClosed
	}

	if addr == nil {
		return conn.WriteToUDP(data, addr)
	}
	if ap := addr.AddrPort(); ap.IsValid() {
		if relay := b.relayFor(ap); relay != nil {
			relay.SendPacket(data)
			return len(data), nil
		}
		if dst := physicalDest(conn, ap); dst != ap {
			return conn.WriteToUDP(data, net.UDPAddrFromAddrPort(dst))
		}
	}
	return conn.WriteToUDP(data, addr)
}

// physicalDest returns where a packet for ap must go on the physical socket:
// on an IPv6-only network with a NAT64 prefix (see package nat64), IPv4
// destinations are rewritten to their synthesized IPv6 address, since the
// socket has no IPv4 route there. An IPv4-only socket is left alone.
func physicalDest(conn *net.UDPConn, ap netip.AddrPort) netip.AddrPort {
	if !nat64.Current().IsValid() {
		return ap
	}
	if la, ok := conn.LocalAddr().(*net.UDPAddr); ok && la.IP.To4() != nil {
		return ap
	}
	return nat64.SynthesizeAddrPort(ap)
}

// peerAddrPort normalizes the source of a received packet to the form
// endpoints are stored in: IPv4-mapped addresses are unmapped, and NAT64
// synthesized addresses are mapped back to the IPv4 address they stand for.
func peerAddrPort(addr *net.UDPAddr) netip.AddrPort {
	addrPort := addr.AddrPort()
	if addrPort.Addr().Is4In6() {
		addrPort = netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port())
	}
	return nat64.UnsynthesizeAddrPort(addrPort)
}

// Close implements the WireGuard Bind interface.
// It decrements the reference count and closes the connection if no references remain.
func (b *SharedBind) Close() error {
	return b.Release()
}

// Open implements the WireGuard Bind interface.
// Since the connection is already open, this just sets up the receive functions.
func (b *SharedBind) Open(uport uint16) ([]wgConn.ReceiveFunc, uint16, error) {
	if b.closed.Load() {
		return nil, 0, net.ErrClosed
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.udpConn == nil {
		return nil, 0, net.ErrClosed
	}
	b.setOffload(b.udpConn)

	// Set up IPv4 and IPv6 packet connections for advanced features
	if runtime.GOOS == "linux" || runtime.GOOS == "android" {
		b.ipv4PC = ipv4.NewPacketConn(b.udpConn)
		b.ipv6PC = ipv6.NewPacketConn(b.udpConn)

		// Pre-allocate message buffers for batch operations
		b.prepareBatches()
	}

	// Create receive functions - one for each socket, one for netstack
	recvFuncs := make([]wgConn.ReceiveFunc, 0, 3)

	// Add socket receive function (reads from physical UDP socket)
	recvFuncs = append(recvFuncs, b.makeReceiveSocket(false))

	// Add netstack receive function (reads from injected packets channel)
	recvFuncs = append(recvFuncs, b.makeReceiveNetstack())

	b.readsIPv6 = b.udpConn6 != nil
	if b.readsIPv6 {
		recvFuncs = append(recvFuncs, b.makeReceiveSocket(true))
	}

	b.recvFuncs = recvFuncs
	return recvFuncs, b.port, nil
}

// makeReceiveSocket creates a receive function for physical UDP socket packets,
// from the separate IPv6 socket if ipv6Socket is set.
func (b *SharedBind) makeReceiveSocket(ipv6Socket bool) wgConn.ReceiveFunc {
	// Called with b.mu held
	socket := func() (*net.UDPConn, *ipv4.PacketConn) {
		if ipv6Socket {
			return b.udpConn6, nil
		}
		return b.udpConn, b.ipv4PC
	}
	// Retry state for transient read errors. wireguard-go calls a ReceiveFunc
	// from a single goroutine, so this closure state needs no locking.
	var (
		backoff    time.Duration
		errCount   int
		lastErrLog time.Time
	)
	return func(bufs [][]byte, sizes []int, eps []wgConn.Endpoint) (n int, err error) {
		for {
			if b.closed.Load() {
				return 0, net.ErrClosed
			}

			b.mu.RLock()
			conn, pc := socket()
			b.mu.RUnlock()

			if conn == nil {
				// Socket is nil - check if we're rebinding or truly closed
				if b.closed.Load() {
					return 0, net.ErrClosed
				}

				// Wait for rebind to complete. The IPv6 socket may stay away
				// longer, if it couldn't be opened again.
				b.mu.Lock()
				for !b.closed.Load() {
					if conn, _ := socket(); conn != nil {
						break
					}
					logger.Debug("Receive goroutine waiting for socket rebind to complete")
					b.rebindingCond.Wait()
				}
				b.mu.Unlock()

				// Check again after waking up
				if b.closed.Load() {
					return 0, net.ErrClosed
				}

				// Loop back to retry with new socket
				continue
			}

			// Use batch reading on Linux for performance
			var n int
			var err error
			if pc != nil && (runtime.GOOS == "linux" || runtime.GOOS == "android") {
				n, err = b.receiveIPv4Batch(pc, bufs, sizes, eps)
			} else {
				n, err = b.receiveIPv4Simple(conn, bufs, sizes, eps)
			}

			if err != nil {
				if b.closed.Load() {
					return 0, net.ErrClosed
				}

				// Check if this error is due to rebinding
				b.mu.RLock()
				rebinding := b.rebinding
				current, _ := socket()
				b.mu.RUnlock()

				if rebinding {
					logger.Debug("Receive got error during rebind, waiting for new socket: %v", err)
					// Wait for rebind to complete and retry
					b.mu.Lock()
					for b.rebinding && !b.closed.Load() {
						b.rebindingCond.Wait()
					}
					b.mu.Unlock()

					if b.closed.Load() {
						return 0, net.ErrClosed
					}

					// Retry with new socket
					continue
				}

				// The socket was replaced while we were blocked on the old one:
				// CloseSocket+Rebind (or a bare Rebind) can finish before this
				// goroutine wakes up from the closed fd, so it sees
				// rebinding=false and, before this patch, returned the
				// net.ErrClosed of the OLD socket. wireguard-go treats that as
				// "bind closed" and stops this receive routine for good, so
				// nothing ever read the new socket again.
				if current != conn {
					logger.Debug("Receive error on a replaced socket, retrying on the new one: %v", err)
					backoff = 0
					continue
				}

				// Same socket and the bind is still open. Never hand the error
				// to wireguard-go: RoutineReceiveIncoming returns permanently on
				// net.ErrClosed, on any non-temporary net.Error (ECONNREFUSED,
				// EHOSTUNREACH, ENETUNREACH, ENOBUFS, EADDRNOTAVAIL, ...) and
				// after 10 consecutive temporary ones, and nothing restarts it
				// (only BindUpdate does). The netstack receive routine keeps
				// running, so the device looks alive while the physical socket
				// is never read again. Log, back off, and retry instead.
				if backoff == 0 {
					backoff = 5 * time.Millisecond
				} else if backoff < time.Second {
					backoff *= 2
					if backoff > time.Second {
						backoff = time.Second
					}
				}
				errCount++
				if now := time.Now(); now.Sub(lastErrLog) >= 10*time.Second {
					logger.Warn("SharedBind: UDP receive error (%d since last report), retrying in %v: %v", errCount, backoff, err)
					lastErrLog = now
					errCount = 0
				}
				select {
				case <-b.closeChan:
					return 0, net.ErrClosed
				case <-time.After(backoff):
				}
				continue
			}

			backoff = 0
			return n, nil
		}
	}
}

// makeReceiveNetstack creates a receive function for netstack-injected packets
func (b *SharedBind) makeReceiveNetstack() wgConn.ReceiveFunc {
	return func(bufs [][]byte, sizes []int, eps []wgConn.Endpoint) (n int, err error) {
		select {
		case <-b.closeChan:
			return 0, net.ErrClosed
		case pkt := <-b.netstackPackets:
			if len(pkt.data) <= len(bufs[0]) {
				copy(bufs[0], pkt.data)
				sizes[0] = len(pkt.data)
				eps[0] = pkt.endpoint
				return 1, nil
			}
			// Packet too large for buffer, skip it
			return 0, nil
		}
	}
}

// setOffload turns on segmentation offload for conn where the kernel has it.
func (b *SharedBind) setOffload(conn *net.UDPConn) {
	tx, rx := enableOffload(conn)
	b.txOffload.Store(tx)
	b.rxOffload.Store(rx)
}

// prepareBatches allocates what receiveIPv4Batch reads into.
func (b *SharedBind) prepareBatches() {
	b.ipv4Msgs = make([]ipv4.Message, wgConn.IdealBatchSize)
	for i := range b.ipv4Msgs {
		b.ipv4Msgs[i].Buffers = make([][]byte, 1)
		if i >= len(b.ipv4Msgs)-groMessages {
			b.ipv4Msgs[i].OOB = make([]byte, gsoControlLen)
		}
	}
}

// receiveIPv4Batch uses batch reading for better performance on Linux
func (b *SharedBind) receiveIPv4Batch(pc *ipv4.PacketConn, bufs [][]byte, sizes []int, eps []wgConn.Endpoint) (int, error) {
	// Use pre-allocated messages, just update buffer pointers. The last ones have
	// room for the size of coalesced packets, so take those.
	msgs := b.ipv4Msgs
	if len(bufs) < len(msgs) {
		msgs = msgs[len(msgs)-len(bufs):]
	}
	for i := range msgs {
		msgs[i].Buffers[0] = bufs[i]
	}

	var numMsgs int
	var err error
	if b.rxOffload.Load() {
		first := max(0, len(msgs)-groMessages)
		numMsgs, err = pc.ReadBatch(msgs[first:], 0)
		if err == nil {
			numMsgs = splitCoalesced(msgs, first, numMsgs)
		}
	} else {
		numMsgs, err = pc.ReadBatch(msgs, 0)
	}
	if err != nil {
		return 0, err
	}

	// Process messages and filter out magic packets
	writeIdx := 0
	var lastAddr net.Addr
	var lastEp wgConn.Endpoint
	for i := range msgs[:numMsgs] {
		size := msgs[i].N
		udpAddr, ok := msgs[i].Addr.(*net.UDPAddr)
		if size == 0 || !ok || b.handleMagicPacket(bufs[i][:size], udpAddr) {
			continue
		}

		if writeIdx != i {
			// Need to copy data to the correct position
			copy(bufs[writeIdx], bufs[i][:size])
		}
		sizes[writeIdx] = size
		if msgs[i].Addr != lastAddr {
			// Unmap IPv4-in-IPv6 (and NAT64) addresses to ensure consistency with parsed endpoints
			lastAddr, lastEp = msgs[i].Addr, &wgConn.StdNetEndpoint{AddrPort: peerAddrPort(udpAddr)}
		}
		eps[writeIdx] = lastEp
		writeIdx++
	}

	return writeIdx, nil
}

// receiveIPv4Simple uses simple ReadFromUDP for non-Linux platforms
func (b *SharedBind) receiveIPv4Simple(conn *net.UDPConn, bufs [][]byte, sizes []int, eps []wgConn.Endpoint) (int, error) {
	// No read deadline - we rely on socket close to unblock during rebind.
	// The caller (makeReceiveSocket) handles rebind state when errors occur.
	for {
		n, addr, err := conn.ReadFromUDP(bufs[0])
		if err != nil {
			return 0, err
		}

		// Check for magic test packet and handle it directly
		if b.handleMagicPacket(bufs[0][:n], addr) {
			// Magic packet was handled, read another packet
			continue
		}

		sizes[0] = n
		if addr != nil {
			// Unmap IPv4-in-IPv6 (and NAT64) addresses to ensure consistency with parsed endpoints
			eps[0] = &wgConn.StdNetEndpoint{AddrPort: peerAddrPort(addr)}
		}

		return 1, nil
	}
}

// IsMagicPacket reports whether payload is one of our connectivity-test magic
// packets (a MagicTestRequest, MagicTestResponse or ReflectRequest). These packets are meant to
// travel directly between physical UDP sockets and must never be encapsulated by
// WireGuard - e.g. if OS routing mistakenly sends one into a WireGuard TUN
// interface (because the destination falls inside a routed tunnel subnet), it
// should be dropped there rather than tunneled, which would otherwise make a
// LAN-local endpoint test falsely appear to succeed over the tunnel.
func IsMagicPacket(payload []byte) bool {
	if len(payload) >= MagicTestRequestLen && bytes.HasPrefix(payload, MagicTestRequest) {
		return true
	}
	if len(payload) >= MagicTestResponseLen && bytes.HasPrefix(payload, MagicTestResponse) {
		return true
	}
	// Through the tunnel, gerbil would see the exit node's address
	return bytes.HasPrefix(payload, ReflectRequest)
}

// handleMagicPacket checks if the packet is a magic test packet and responds if so.
// Returns true if the packet was a magic packet and was handled (should not be passed to WireGuard).
func (b *SharedBind) handleMagicPacket(data []byte, addr *net.UDPAddr) bool {
	// Check if this is a test request packet
	if len(data) >= MagicTestRequestLen && bytes.HasPrefix(data, MagicTestRequest) {
		// logger.Debug("Received magic test REQUEST from %s, sending response", addr.String())
		// Extract the random data portion to echo back
		echoData := data[len(MagicTestRequest) : len(MagicTestRequest)+MagicPacketDataLen]

		// Build response packet
		response := make([]byte, MagicTestResponseLen)
		copy(response, MagicTestResponse)
		copy(response[len(MagicTestResponse):], echoData)

		// Send response back to sender
		if conn := b.connFor(addr.AddrPort().Addr()); conn != nil {
			_, _ = conn.WriteToUDP(response, addr)
		}

		return true
	}

	// Check if this is a test response packet
	if len(data) >= MagicTestResponseLen && bytes.HasPrefix(data, MagicTestResponse) {
		// logger.Debug("Received magic test RESPONSE from %s", addr.String())
		// Extract the echoed data
		echoData := data[len(MagicTestResponse) : len(MagicTestResponse)+MagicPacketDataLen]

		// Call the callback if set
		callbackPtr := b.magicResponseCallback.Load()
		if callbackPtr != nil {
			callback := *callbackPtr
			callback(peerAddrPort(addr), echoData)
		} else {
			logger.Debug("Magic response received but no callback registered")
		}

		return true
	}

	if len(data) > len(ReflectResponse)+MagicPacketDataLen && bytes.HasPrefix(data, ReflectResponse) {
		if callback := b.reflectCallback.Load(); callback != nil {
			rest := data[len(ReflectResponse):]
			(*callback)(peerAddrPort(addr), bytes.Clone(rest[:MagicPacketDataLen]), string(rest[MagicPacketDataLen:]))
		}
		return true
	}

	return false
}

// Send implements the WireGuard Bind interface.
// It sends packets to the specified endpoint, routing through the appropriate
// source (netstack or physical socket) based on where the endpoint's packets came from.
func (b *SharedBind) Send(bufs [][]byte, ep wgConn.Endpoint) error {
	if b.closed.Load() {
		return net.ErrClosed
	}

	// Extract the destination address from the endpoint
	var destAddrPort netip.AddrPort

	// Try to cast to StdNetEndpoint first (most common case, avoid allocations)
	if stdEp, ok := ep.(*wgConn.StdNetEndpoint); ok {
		destAddrPort = stdEp.AddrPort
	} else {
		// Fallback: construct from DstIP and DstToBytes
		dstBytes := ep.DstToBytes()
		if len(dstBytes) >= 6 { // Minimum for IPv4 (4 bytes) + port (2 bytes)
			var addr netip.Addr
			var port uint16

			if len(dstBytes) >= 18 { // IPv6 (16 bytes) + port (2 bytes)
				addr, _ = netip.AddrFromSlice(dstBytes[:16])
				port = uint16(dstBytes[16]) | uint16(dstBytes[17])<<8
			} else { // IPv4
				addr, _ = netip.AddrFromSlice(dstBytes[:4])
				port = uint16(dstBytes[4]) | uint16(dstBytes[5])<<8
			}

			if addr.IsValid() {
				destAddrPort = netip.AddrPortFrom(addr, port)
			}
		}
	}

	if !destAddrPort.IsValid() {
		return fmt.Errorf("could not extract destination address from endpoint")
	}

	// Check if this endpoint came from netstack - if so, send through netstack
	// Use AddrPort directly as key (more efficient than string conversion)
	if _, isNetstackEndpoint := b.netstackEndpoints.Load(destAddrPort); isNetstackEndpoint {
		connPtr := b.netstackConn.Load()
		if connPtr != nil && *connPtr != nil {
			netstackConn := *connPtr
			destAddr := net.UDPAddrFromAddrPort(destAddrPort)
			// Send all buffers through netstack
			for _, buf := range bufs {
				_, err := netstackConn.WriteTo(buf, destAddr)
				if err != nil {
					return err
				}
			}
			return nil
		}
		// Fall through to socket if netstack conn not available
	}

	if relay := b.relayFor(destAddrPort); relay != nil {
		for _, buf := range bufs {
			relay.SendPacket(buf)
		}
		return nil
	}

	// Send through the physical UDP socket (for hole-punched clients)
	conn := b.connFor(destAddrPort.Addr())
	if conn == nil {
		return net.ErrClosed
	}

	dest := physicalDest(conn, destAddrPort)
	dest = netip.AddrPortFrom(dest.Addr().Unmap(), dest.Port())
	if len(bufs) > 1 && b.txOffload.Load() {
		works, err := sendOffloaded(conn, bufs, dest)
		if !works {
			logger.Debug("Turning off UDP segmentation offload, the network card doesn't support it")
			b.txOffload.Store(false)
		}
		return err
	}
	return sendEach(conn, bufs, dest)
}

// sendEach sends every packet with a system call of its own.
func sendEach(conn *net.UDPConn, bufs [][]byte, addr netip.AddrPort) error {
	for _, buf := range bufs {
		if _, err := conn.WriteToUDPAddrPort(buf, addr); err != nil {
			return err
		}
	}
	return nil
}

// SetMark implements the WireGuard Bind interface.
// It's a no-op for this implementation.
func (b *SharedBind) SetMark(mark uint32) error {
	// Not implemented for this use case
	return nil
}

// BatchSize returns the preferred batch size for sending packets.
func (b *SharedBind) BatchSize() int {
	if runtime.GOOS == "linux" || runtime.GOOS == "android" {
		return wgConn.IdealBatchSize
	}
	return 1
}

// ParseEndpoint creates a new endpoint from a string address.
func (b *SharedBind) ParseEndpoint(s string) (wgConn.Endpoint, error) {
	addrPort, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &wgConn.StdNetEndpoint{AddrPort: addrPort}, nil
}
