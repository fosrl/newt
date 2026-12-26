package bind

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/tcprelay"
	wgConn "golang.zx2c4.com/wireguard/conn"
)

// WireGuard message types, the first byte of a packet
const (
	wgHandshakeInitiation = 1
	wgHandshakeResponse   = 2
)

var errNoHandshake = errors.New("no handshake over TCP")

// Variables so that tests don't have to wait.
var (
	// handshakeWait is how long a handshake may go unanswered before trying the
	// other transport. WireGuard itself tries again after 5s.
	handshakeWait = 3 * time.Second
	// fallbackRetryMin and Max bound the wait after TCP didn't work either.
	fallbackRetryMin = 15 * time.Second
	fallbackRetryMax = 5 * time.Minute
	// udpTryMin and Max bound the wait between tries to go back to UDP.
	udpTryMin = time.Minute
	udpTryMax = 10 * time.Minute
)

// FallbackBind is a WireGuard bind that can reach one of the device's peers, the
// exit node, over TCP. That peer uses UDP too until handshakes over UDP get no
// answer. The exit node's WireGuard port can't be asked for a reply the way its
// relay port can, so the handshakes are what tells whether a transport works. The
// other peers always use the UDP bind.
//
// On TCP it tries UDP again now and then by sending a handshake there. WireGuard
// keeps the current session until a new one is complete, so the tunnel doesn't
// notice when that fails.
type FallbackBind struct {
	wgConn.Bind // the UDP bind

	current atomic.Pointer[fallback] // nil unless started
	packets chan tcpPacket           // from the TCP connection

	mu   sync.Mutex    // protects open, and held while replacing current
	open chan struct{} // closed by Close
}

type tcpPacket struct {
	data []byte
	from wgConn.Endpoint
}

// fallback decides how to reach one exit node.
type fallback struct {
	bind      *FallbackBind
	server    netip.AddrPort
	ep        wgConn.Endpoint // server, as the UDP bind represents it
	handshake func()
	dialer    tcprelay.Dialer

	ctx    context.Context
	cancel context.CancelFunc

	tcp    atomic.Pointer[tcprelay.Conn] // nil while on UDP
	tryUDP atomic.Bool                   // send handshakes over UDP although on TCP

	unanswered  chan struct{} // a handshake was sent
	udpResponse chan struct{} // the peer answered one over UDP
	tcpResponse chan struct{} // the peer answered one over TCP

	mu             sync.Mutex // protects lastInitiation
	lastInitiation []byte
}

// NewFallbackBind wraps udp. Until Start it does nothing else.
func NewFallbackBind(udp wgConn.Bind) *FallbackBind {
	return &FallbackBind{Bind: udp, packets: make(chan tcpPacket, 1024)}
}

// Start lets the bind use TCP to reach the peer whose endpoint is server, instead
// of the one it was started for before. handshake must make the device send that
// peer a handshake. startOnTCP skips trying UDP first, for when it is known not to
// work. Call Stop when the peer is removed.
func (b *FallbackBind) Start(server netip.AddrPort, handshake func(), dialer tcprelay.Dialer, startOnTCP bool) error {
	server = unmap(server)
	ep, err := b.Bind.ParseEndpoint(server.String())
	if err != nil {
		return err
	}
	f := &fallback{
		bind:        b,
		server:      server,
		ep:          ep,
		handshake:   handshake,
		dialer:      dialer,
		unanswered:  make(chan struct{}, 1),
		udpResponse: make(chan struct{}, 1),
		tcpResponse: make(chan struct{}, 1),
	}
	f.ctx, f.cancel = context.WithCancel(context.Background())
	b.replace(f)
	go f.run(startOnTCP)
	return nil
}

// BlockedServer returns the peer's address if the tunnel goes over TCP, and an
// invalid address if it uses UDP.
func (b *FallbackBind) BlockedServer() netip.Addr {
	f := b.current.Load()
	if f == nil || f.tcp.Load() == nil {
		return netip.Addr{}
	}
	return f.server.Addr()
}

// Stop ends the TCP connection and the switching between transports.
func (b *FallbackBind) Stop() { b.replace(nil) }

func (b *FallbackBind) replace(f *fallback) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if old := b.current.Swap(f); old != nil {
		old.cancel()
	}
}

// fallbackFor returns what decides about packets for ep, or nil if they always go
// over UDP.
func (b *FallbackBind) fallbackFor(ep wgConn.Endpoint) *fallback {
	f := b.current.Load()
	if f == nil {
		return nil
	}
	var addr netip.AddrPort
	if std, ok := ep.(*wgConn.StdNetEndpoint); ok {
		addr = std.AddrPort
	} else {
		addr, _ = netip.ParseAddrPort(ep.DstToString())
	}
	if unmap(addr) != f.server {
		return nil
	}
	return f
}

func unmap(addr netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
}

// Open implements conn.Bind.
func (b *FallbackBind) Open(port uint16) ([]wgConn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	b.mu.Lock()
	open := make(chan struct{})
	b.open = open
	b.mu.Unlock()

	wrapped := make([]wgConn.ReceiveFunc, 0, len(fns)+1)
	for _, fn := range fns {
		wrapped = append(wrapped, func(bufs [][]byte, sizes []int, eps []wgConn.Endpoint) (int, error) {
			n, err := fn(bufs, sizes, eps)
			for i := range n {
				if sizes[i] > 0 && bufs[i][0] == wgHandshakeResponse {
					if f := b.fallbackFor(eps[i]); f != nil {
						signal(f.udpResponse)
					}
				}
			}
			return n, err
		})
	}
	wrapped = append(wrapped, func(bufs [][]byte, sizes []int, eps []wgConn.Endpoint) (int, error) {
		for {
			select {
			case <-open:
				return 0, net.ErrClosed
			case packet := <-b.packets:
				if len(packet.data) > len(bufs[0]) {
					continue
				}
				sizes[0] = copy(bufs[0], packet.data)
				eps[0] = packet.from
				return 1, nil
			}
		}
	})
	return wrapped, actual, nil
}

// Close implements conn.Bind. WireGuard also calls it before it opens the bind,
// which must not count: a SharedBind keeps track of who still uses it.
func (b *FallbackBind) Close() error {
	b.mu.Lock()
	open := b.open
	b.open = nil
	b.mu.Unlock()
	if open == nil {
		return nil
	}
	close(open)
	return b.Bind.Close()
}

// Send implements conn.Bind.
func (b *FallbackBind) Send(bufs [][]byte, ep wgConn.Endpoint) error {
	if f := b.fallbackFor(ep); f != nil {
		return f.send(bufs, ep)
	}
	return b.Bind.Send(bufs, ep)
}

func (f *fallback) send(bufs [][]byte, ep wgConn.Endpoint) error {
	tcp := f.tcp.Load()
	for i, buf := range bufs {
		if len(buf) == 0 || buf[0] != wgHandshakeInitiation {
			continue
		}
		f.mu.Lock()
		f.lastInitiation = bytes.Clone(buf)
		f.mu.Unlock()
		signal(f.unanswered)
		if tcp != nil && f.tryUDP.Load() {
			// WireGuard sends handshakes on their own
			return f.bind.Bind.Send(bufs[i:i+1], ep)
		}
	}
	if tcp == nil {
		return f.bind.Bind.Send(bufs, ep)
	}
	for _, buf := range bufs {
		tcp.SendPacket(buf)
	}
	return nil
}

func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func drain(ch chan struct{}) {
	select {
	case <-ch:
	default:
	}
}

// answered waits for a handshake response on ch.
func (f *fallback) answered(ch chan struct{}) bool {
	select {
	case <-ch:
		return true
	case <-time.After(handshakeWait):
	case <-f.ctx.Done():
	}
	return false
}

func (f *fallback) run(startOnTCP bool) {
	defer f.useUDP()
	var retry time.Duration // wait after the last failed TCP attempt
	worked := false         // the last handshake over UDP was answered
	for f.ctx.Err() == nil {
		if !startOnTCP {
			// On UDP: wait for a handshake that gets no answer
			select {
			case <-f.ctx.Done():
				return
			case <-f.unanswered:
			}
			if f.answered(f.udpResponse) {
				retry, worked = 0, true
				drain(f.unanswered)
				continue
			}
			if worked {
				// One lost packet doesn't mean UDP stopped working
				worked = false
				continue
			}
		}
		startOnTCP = false

		worked = false
		if err := f.useTCP(); err != nil {
			if f.ctx.Err() != nil {
				return
			}
			retry = min(max(retry*2, fallbackRetryMin), fallbackRetryMax)
			logger.Debug("The exit node doesn't answer over UDP and can't be reached over TCP either, trying again in %v: %v", retry, err)
			select {
			case <-f.ctx.Done():
				return
			case <-time.After(retry):
			}
			// Only what happens from now on counts
			drain(f.udpResponse)
			drain(f.unanswered)
			continue
		}
		retry = 0
		logger.Warn("This network seems to block UDP: the tunnel to the exit node uses TCP, expect more delay")
		if f.stayOnTCP() {
			logger.Info("UDP to the exit node works again, the tunnel no longer uses TCP")
		} else if f.ctx.Err() == nil {
			logger.Info("TCP connection to the exit node closed")
			// UDP most likely still doesn't work, so don't wait to find out
			startOnTCP = true
		}
		f.useUDP()
		drain(f.udpResponse)
	}
}

// useTCP switches to TCP and returns once a handshake was answered there.
func (f *fallback) useTCP() error {
	conn, err := f.dialer.Dial(f.ctx, []netip.Addr{f.server.Addr()}, tcprelay.PathWireGuard)
	if err != nil {
		return err
	}
	drain(f.tcpResponse)
	f.tcp.Store(conn)
	go func() {
		_ = conn.Run(func(packet []byte) {
			if packet[0] == wgHandshakeResponse {
				signal(f.tcpResponse)
			}
			select {
			case f.bind.packets <- tcpPacket{data: bytes.Clone(packet), from: f.ep}:
			default:
			}
		})
	}()

	// The device won't send another handshake until 5s after the last, so send
	// that one again. If it did arrive over UDP, the exit node ignores it and
	// the device's next one counts.
	f.mu.Lock()
	last := f.lastInitiation
	f.mu.Unlock()
	if last != nil {
		conn.SendPacket(last)
	}
	err = errNoHandshake
	deadline := time.After(3 * handshakeWait)
	again := time.NewTicker(handshakeWait / 3)
	defer again.Stop()
	for waiting := true; waiting; {
		select {
		case <-f.tcpResponse:
			return nil
		case <-again.C:
			f.handshake()
		case <-conn.Done():
			waiting = false
		case <-deadline:
			waiting = false
		case <-f.ctx.Done():
			waiting = false
		}
	}
	f.useUDP()
	return err
}

func (f *fallback) useUDP() {
	f.tryUDP.Store(false)
	if conn := f.tcp.Swap(nil); conn != nil {
		conn.Close()
	}
}

// stayOnTCP returns true once UDP works, or false when the TCP connection closed.
func (f *fallback) stayOnTCP() bool {
	conn := f.tcp.Load()
	wait := udpTryMin
	for {
		select {
		case <-f.ctx.Done():
			return false
		case <-conn.Done():
			return false
		case <-time.After(wait):
		}
		wait = min(wait*2, udpTryMax)

		drain(f.udpResponse)
		f.tryUDP.Store(true)
		f.handshake()
		if f.answered(f.udpResponse) {
			return true
		}
		f.tryUDP.Store(false)
	}
}
