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

// FallbackBind is a WireGuard bind for a device with one peer, an exit node. It
// uses UDP, and goes over TCP when handshakes over UDP get no answer. The exit
// node's WireGuard port can't be asked for a reply the way its relay port can, so
// the handshakes are what tells whether a transport works.
//
// On TCP it tries UDP again now and then by sending a handshake there. WireGuard
// keeps the current session until a new one is complete, so the tunnel doesn't
// notice when that fails.
type FallbackBind struct {
	wgConn.Bind // the UDP bind

	server    netip.Addr
	handshake func()
	dialer    tcprelay.Dialer

	ctx    context.Context
	cancel context.CancelFunc

	tcp     atomic.Pointer[tcprelay.Conn] // nil while on UDP
	tryUDP  atomic.Bool                   // send handshakes over UDP although on TCP
	packets chan []byte                   // from the TCP connection
	// ep is the peer, as the UDP bind represents it. Set by the first Send.
	ep atomic.Pointer[wgConn.Endpoint]

	unanswered  chan struct{} // a handshake was sent
	udpResponse chan struct{} // the peer answered one over UDP
	tcpResponse chan struct{} // the peer answered one over TCP

	mu             sync.Mutex    // protects the fields below
	open           chan struct{} // closed by Close
	lastInitiation []byte
}

// NewFallbackBind wraps udp. Until Start it does nothing else.
func NewFallbackBind(udp wgConn.Bind) *FallbackBind {
	ctx, cancel := context.WithCancel(context.Background())
	return &FallbackBind{
		Bind:        udp,
		ctx:         ctx,
		cancel:      cancel,
		packets:     make(chan []byte, 1024),
		unanswered:  make(chan struct{}, 1),
		udpResponse: make(chan struct{}, 1),
		tcpResponse: make(chan struct{}, 1),
	}
}

// Start lets the bind use TCP to reach the peer on server. handshake must make
// the device send a handshake. startOnTCP skips trying UDP first, for when it is
// known not to work. Call Start once, and Stop when the device is closed.
func (b *FallbackBind) Start(server netip.Addr, handshake func(), dialer tcprelay.Dialer, startOnTCP bool) {
	b.server = server.Unmap()
	b.handshake = handshake
	b.dialer = dialer
	go b.run(startOnTCP)
}

// BlockedServer returns the peer's address if the tunnel goes over TCP, and an
// invalid address if it uses UDP.
func (b *FallbackBind) BlockedServer() netip.Addr {
	if b.tcp.Load() == nil {
		return netip.Addr{}
	}
	return b.server
}

// Stop ends the TCP connection and the switching between transports.
func (b *FallbackBind) Stop() { b.cancel() }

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
					signal(b.udpResponse)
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
				ep := b.ep.Load()
				if ep == nil || len(packet) > len(bufs[0]) {
					continue
				}
				sizes[0] = copy(bufs[0], packet)
				eps[0] = *ep
				return 1, nil
			}
		}
	})
	return wrapped, actual, nil
}

// Close implements conn.Bind.
func (b *FallbackBind) Close() error {
	b.mu.Lock()
	if b.open != nil {
		close(b.open)
		b.open = nil
	}
	b.mu.Unlock()
	return b.Bind.Close()
}

// Send implements conn.Bind.
func (b *FallbackBind) Send(bufs [][]byte, ep wgConn.Endpoint) error {
	if b.ep.Load() == nil {
		b.ep.Store(&ep)
	}
	tcp := b.tcp.Load()
	for i, buf := range bufs {
		if len(buf) == 0 || buf[0] != wgHandshakeInitiation {
			continue
		}
		b.mu.Lock()
		b.lastInitiation = bytes.Clone(buf)
		b.mu.Unlock()
		signal(b.unanswered)
		if tcp != nil && b.tryUDP.Load() {
			// WireGuard sends handshakes on their own
			return b.Bind.Send(bufs[i:i+1], ep)
		}
	}
	if tcp == nil {
		return b.Bind.Send(bufs, ep)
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
func (b *FallbackBind) answered(ch chan struct{}) bool {
	select {
	case <-ch:
		return true
	case <-time.After(handshakeWait):
	case <-b.ctx.Done():
	}
	return false
}

func (b *FallbackBind) run(startOnTCP bool) {
	defer b.useUDP()
	var retry time.Duration // wait after the last failed TCP attempt
	worked := false         // the last handshake over UDP was answered
	for b.ctx.Err() == nil {
		if !startOnTCP {
			// On UDP: wait for a handshake that gets no answer
			select {
			case <-b.ctx.Done():
				return
			case <-b.unanswered:
			}
			if b.answered(b.udpResponse) {
				retry, worked = 0, true
				drain(b.unanswered)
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
		if err := b.useTCP(); err != nil {
			if b.ctx.Err() != nil {
				return
			}
			retry = min(max(retry*2, fallbackRetryMin), fallbackRetryMax)
			logger.Debug("The exit node doesn't answer over UDP and can't be reached over TCP either, trying again in %v: %v", retry, err)
			select {
			case <-b.ctx.Done():
				return
			case <-time.After(retry):
			}
			// Only what happens from now on counts
			drain(b.udpResponse)
			drain(b.unanswered)
			continue
		}
		retry = 0
		logger.Warn("This network seems to block UDP: the tunnel to the exit node uses TCP, expect more delay")
		if b.stayOnTCP() {
			logger.Info("UDP to the exit node works again, the tunnel no longer uses TCP")
		} else if b.ctx.Err() == nil {
			logger.Info("TCP connection to the exit node closed")
			// UDP most likely still doesn't work, so don't wait to find out
			startOnTCP = true
		}
		b.useUDP()
		drain(b.udpResponse)
	}
}

// useTCP switches to TCP and returns once a handshake was answered there.
func (b *FallbackBind) useTCP() error {
	conn, err := b.dialer.Dial(b.ctx, []netip.Addr{b.server}, tcprelay.PathWireGuard)
	if err != nil {
		return err
	}
	drain(b.tcpResponse)
	b.tcp.Store(conn)
	go func() {
		_ = conn.Run(func(packet []byte) {
			if packet[0] == wgHandshakeResponse {
				signal(b.tcpResponse)
			}
			select {
			case b.packets <- bytes.Clone(packet):
			default:
			}
		})
	}()

	// The device won't send another handshake until 5s after the last, so send
	// that one again. If it did arrive over UDP, the exit node ignores it and
	// the device's next one counts.
	b.mu.Lock()
	last := b.lastInitiation
	b.mu.Unlock()
	if last != nil {
		conn.SendPacket(last)
	}
	err = errNoHandshake
	deadline := time.After(3 * handshakeWait)
	again := time.NewTicker(handshakeWait / 3)
	defer again.Stop()
	for waiting := true; waiting; {
		select {
		case <-b.tcpResponse:
			return nil
		case <-again.C:
			b.handshake()
		case <-conn.Done():
			waiting = false
		case <-deadline:
			waiting = false
		case <-b.ctx.Done():
			waiting = false
		}
	}
	b.useUDP()
	return err
}

func (b *FallbackBind) useUDP() {
	b.tryUDP.Store(false)
	if conn := b.tcp.Swap(nil); conn != nil {
		conn.Close()
	}
}

// stayOnTCP returns true once UDP works, or false when the TCP connection closed.
func (b *FallbackBind) stayOnTCP() bool {
	conn := b.tcp.Load()
	wait := udpTryMin
	for {
		select {
		case <-b.ctx.Done():
			return false
		case <-conn.Done():
			return false
		case <-time.After(wait):
		}
		wait = min(wait*2, udpTryMax)

		drain(b.udpResponse)
		b.tryUDP.Store(true)
		b.handshake()
		if b.answered(b.udpResponse) {
			return true
		}
		b.tryUDP.Store(false)
	}
}
