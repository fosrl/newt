package holepunch

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/fosrl/newt/bind"
	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/nat64"
	"github.com/fosrl/newt/tcprelay"
)

// Some networks block UDP. For each exit node, a check asks the relay port for a
// reply every now and then. If none comes but the exit node accepts a TCP relay
// connection, everything for its relay port goes over that instead, until UDP
// answers again. An exit node too old to reply is also too old to accept the
// connection, so nothing changes for those. See docs/tcp-relay.md.

// Variables so that tests don't have to wait.
var (
	udpCheckInterval    = 30 * time.Second // while on UDP
	tcpCheckInterval    = 15 * time.Second // while on TCP
	udpCheckMinInterval = 5 * time.Second  // between checks asked for by hole punches
	tcpRetryMax         = 5 * time.Minute  // longest wait after TCP didn't work either
	// udpReturnGrace is how long the TCP connection stays open after going back
	// to UDP, for packets on their way.
	udpReturnGrace = 2 * time.Second
)

const (
	// udpReturnChecks is how many checks in a row UDP has to answer before going
	// back to it. It doubles every time UDP fails again after that.
	udpReturnChecks    = 3
	udpReturnChecksMax = 40
)

// SetTCPRelay sets how exit nodes are connected to over TCP when UDP is blocked,
// or turns that off. Call it before Start.
func (m *Manager) SetTCPRelay(enabled bool, dialer tcprelay.Dialer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tcpRelayDisabled = !enabled
	m.tcpDialer = dialer
}

// UDPBlocked reports whether the network blocks UDP to any exit node, so that its
// traffic goes over TCP.
func (m *Manager) UDPBlocked() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.udpBlocked) > 0
}

func (m *Manager) setUDPBlocked(c *udpCheck, blocked bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !blocked {
		delete(m.udpBlocked, c)
		return
	}
	if m.udpBlocked == nil {
		m.udpBlocked = make(map[*udpCheck]bool)
	}
	m.udpBlocked[c] = true
}

// kickUDPChecks has every exit node checked soon. networkChanged also drops what
// was learned about the network before.
func (m *Manager) kickUDPChecks(networkChanged bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.udpChecks {
		ch := c.kick
		if networkChanged {
			ch = c.networkChanged
		}
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// udpChecks runs a udpCheck for each exit node of one run of the manager.
type udpChecks struct {
	m      *Manager
	ctx    context.Context
	stop   context.CancelFunc
	checks map[string]*udpCheck // by endpoint
}

func newUDPChecks(m *Manager) *udpChecks {
	ctx, cancel := context.WithCancel(context.Background())
	return &udpChecks{m: m, ctx: ctx, stop: cancel, checks: make(map[string]*udpCheck)}
}

// update starts and stops checks to match nodes. addrs holds what the endpoints
// resolved to; one that didn't resolve this time keeps its check.
func (u *udpChecks) update(nodes []ExitNode, addrs map[string][]*net.UDPAddr) {
	u.m.mu.Lock()
	defer u.m.mu.Unlock()
	if u.m.tcpRelayDisabled {
		return
	}

	wanted := make(map[string]bool, len(nodes))
	for _, node := range nodes {
		wanted[node.Endpoint] = true
		var resolved []netip.AddrPort
		for _, addr := range addrs[node.Endpoint] {
			ap := addr.AddrPort()
			resolved = append(resolved, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
		}
		if len(resolved) == 0 {
			continue
		}
		c, ok := u.checks[node.Endpoint]
		if !ok {
			ctx, cancel := context.WithCancel(u.ctx)
			c = &udpCheck{
				m:              u.m,
				endpoint:       node.Endpoint,
				cancel:         cancel,
				newAddrs:       make(chan []netip.AddrPort, 1),
				kick:           make(chan struct{}, 1),
				networkChanged: make(chan struct{}, 1),
			}
			u.checks[node.Endpoint] = c
			go c.run(ctx, resolved)
			continue
		}
		select { // replace an update that wasn't read yet
		case <-c.newAddrs:
		default:
		}
		c.newAddrs <- resolved
	}
	for endpoint, c := range u.checks {
		if !wanted[endpoint] {
			c.cancel()
			delete(u.checks, endpoint)
		}
	}
	u.m.udpChecks = u.checks
}

// udpCheck decides whether one exit node is reached over UDP or TCP.
type udpCheck struct {
	m        *Manager
	endpoint string
	cancel   context.CancelFunc

	newAddrs       chan []netip.AddrPort
	kick           chan struct{}
	networkChanged chan struct{}

	// Below is only used by run
	addrs []netip.AddrPort
	tcp   *tcprelay.Conn // nil while on UDP
	since time.Time      // when tcp was opened
}

func (c *udpCheck) run(ctx context.Context, addrs []netip.AddrPort) {
	c.addrs = addrs
	defer func() {
		if c.tcp != nil {
			c.leaveTCP(0)
		}
	}()

	var (
		answered     bool // UDP worked on this network
		answers      int  // in a row, while on TCP
		returnChecks = udpReturnChecks
		tcpRetry     time.Duration // wait after the last failed TCP attempt
		tcpRetryAt   time.Time
	)
	timer := time.NewTimer(0)
	defer timer.Stop()
	lastCheck := time.Time{}

	for {
		var tcpClosed <-chan struct{}
		if c.tcp != nil {
			tcpClosed = c.tcp.Done()
		}
		select {
		case <-ctx.Done():
			return
		case c.addrs = <-c.newAddrs:
			if c.tcp != nil {
				c.routeOverTCP()
			}
			continue
		case <-c.networkChanged:
			// The TCP connection belongs to the old network
			if c.tcp != nil {
				c.leaveTCP(0)
			}
			answered, answers, returnChecks = false, 0, udpReturnChecks
			tcpRetry, tcpRetryAt = 0, time.Time{}
		case <-c.kick:
			if wait := udpCheckMinInterval - time.Since(lastCheck); wait > 0 {
				continue
			}
		case <-tcpClosed:
			logger.Info("TCP connection to exit node %s closed, connecting again", c.endpoint)
			c.leaveTCP(0)
			answers = 0
			if time.Since(c.since) < udpCheckMinInterval {
				// It accepts connections but doesn't keep them
				tcpRetryAt = time.Now().Add(udpCheckInterval)
			} else if c.useTCP(ctx) == nil {
				continue
			}
		case <-timer.C:
		}

		lastCheck = time.Now()
		ok := c.udpAnswers(ctx)
		if !ok && answered && c.tcp == nil {
			// It did work, so be sure before giving up on it
			ok = c.udpAnswers(ctx)
		}
		if ctx.Err() != nil {
			return
		}

		switch {
		case c.tcp != nil && ok:
			if answers++; answers >= returnChecks {
				logger.Info("UDP to exit node %s works again, no longer using TCP", c.endpoint)
				c.leaveTCP(udpReturnGrace)
				c.punch()
				answered, answers = true, 0
				returnChecks = min(returnChecks*2, udpReturnChecksMax)
			}
		case c.tcp != nil:
			answers = 0
		case ok:
			answered = true
			tcpRetry, tcpRetryAt = 0, time.Time{}
		case !time.Now().Before(tcpRetryAt):
			if err := c.useTCP(ctx); err != nil {
				tcpRetry = min(max(tcpRetry*2, udpCheckInterval), tcpRetryMax)
				tcpRetryAt = time.Now().Add(tcpRetry)
				logger.Debug("Exit node %s doesn't answer over UDP and can't be reached over TCP either, trying again in %v: %v", c.endpoint, tcpRetry, err)
			} else {
				answered = false
				tcpRetry = 0
				logger.Warn("This network seems to block UDP: using TCP to reach exit node %s, expect more delay", c.endpoint)
			}
		}

		timer.Reset(c.interval())
	}
}

// interval is how long to wait until the next check.
func (c *udpCheck) interval() time.Duration {
	interval := udpCheckInterval
	if c.tcp != nil {
		interval = tcpCheckInterval
	}
	// Hole punches further apart than usual mean the device saves power
	c.m.mu.Lock()
	defer c.m.mu.Unlock()
	if c.m.sendHolepunchIntervalMax > c.m.defaultIntervalMax {
		interval = max(interval, c.m.sendHolepunchIntervalMax)
	}
	return interval
}

// useTCP connects to the exit node and sends everything for it that way.
func (c *udpCheck) useTCP(ctx context.Context) error {
	c.m.mu.Lock()
	dialer := c.m.tcpDialer
	c.m.mu.Unlock()

	hosts := make([]netip.Addr, len(c.addrs))
	for i, addr := range c.addrs {
		hosts[i] = addr.Addr()
	}
	conn, err := dialer.Dial(ctx, hosts, tcprelay.PathRelay)
	if err != nil {
		return err
	}
	// Dial connects to one of addrs, and they all have the relay port
	from := netip.AddrPortFrom(conn.Addr(), c.addrs[0].Port())
	c.tcp, c.since = conn, time.Now()
	c.routeOverTCP()
	go func() {
		err := conn.Run(func(packet []byte) { c.m.sharedBind.InjectRelayPacket(packet, from) })
		logger.Debug("TCP connection to exit node %s ended: %v", c.endpoint, err)
	}()
	c.m.setUDPBlocked(c, true)
	// The exit node has to learn where this client is now
	c.punch()
	return nil
}

func (c *udpCheck) routeOverTCP() {
	for _, addr := range c.addrs {
		c.m.sharedBind.SetRelay(addr, c.tcp)
	}
}

// leaveTCP goes back to UDP and closes the TCP connection after grace.
func (c *udpCheck) leaveTCP(grace time.Duration) {
	c.m.sharedBind.ClearRelay(c.tcp)
	if grace > 0 {
		time.AfterFunc(grace, c.tcp.Close)
	} else {
		c.tcp.Close()
	}
	c.tcp = nil
	c.m.setUDPBlocked(c, false)
}

func (c *udpCheck) punch() {
	c.m.mu.Lock()
	node, ok := c.m.exitNodes[c.endpoint]
	c.m.mu.Unlock()
	if !ok {
		return
	}
	addrs := make([]*net.UDPAddr, len(c.addrs))
	for i, addr := range c.addrs {
		addrs[i] = net.UDPAddrFromAddrPort(addr)
	}
	if _, err := c.m.punchExitNode(addrs, node.PublicKey); err != nil {
		logger.Debug("Failed to send hole punch to %s: %v", c.endpoint, err)
	}
}

// udpAnswers asks the exit node's relay port for a reply over UDP.
//
// It uses a socket of its own. The shared one is only read while WireGuard runs,
// and olm needs to know before that: it can't register without a hole punch.
func (c *udpCheck) udpAnswers(ctx context.Context) bool {
	id := make([]byte, bind.MagicPacketDataLen)
	if _, err := rand.Read(id); err != nil {
		return true
	}
	c.m.mu.Lock()
	listen := net.ListenConfig{Control: c.m.tcpDialer.Control}
	c.m.mu.Unlock()

	// Like a hole punch, this goes to the first address it can be sent to
	var conn net.PacketConn
	var to net.Addr
	for _, addr := range c.addrs {
		dst := nat64.SynthesizeAddrPort(addr)
		network := "udp4"
		if dst.Addr().Is6() {
			network = "udp6"
		}
		pc, err := listen.ListenPacket(ctx, network, ":0")
		if err != nil {
			continue
		}
		if _, err := pc.WriteTo(reflectRequest(id), net.UDPAddrFromAddrPort(dst)); err != nil {
			_ = pc.Close()
			continue
		}
		conn, to = pc, net.UDPAddrFromAddrPort(dst)
		break
	}
	if conn == nil {
		return false
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	reply := append(bytes.Clone(bind.ReflectResponse), id...)
	buf := make([]byte, 256)
	for attempt := 1; ; attempt++ {
		_ = conn.SetReadDeadline(time.Now().Add(reflectInterval))
		for {
			n, _, err := conn.ReadFrom(buf)
			if err == nil {
				if bytes.HasPrefix(buf[:n], reply) {
					return true
				}
				continue
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				break
			}
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return false
			}
			// Windows reports ICMP errors for earlier packets here
			time.Sleep(10 * time.Millisecond)
		}
		if attempt == reflectAttempts {
			return false
		}
		if _, err := conn.WriteTo(reflectRequest(id), to); err != nil {
			logger.Debug("Failed to check UDP to exit node %s: %v", c.endpoint, err)
		}
	}
}
