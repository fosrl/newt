package holepunch

import (
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/fosrl/newt/bind"
	"github.com/fosrl/newt/logger"
)

const (
	peerPunchDuration = 3 * time.Second
	peerPunchInterval = 200 * time.Millisecond
	// peerPunchConcurrency bounds how many peers are punched at once, so a site
	// with many relayed clients doesn't flood the socket WireGuard uses.
	peerPunchConcurrency = 128
)

// PeerPuncher opens this side's NAT towards peers by sending test packets to
// their public endpoints. It only sends packets: the WireGuard peers, and
// whatever path they are using, are left alone.
type PeerPuncher struct {
	sharedBind *bind.SharedBind
	duration   time.Duration
	interval   time.Duration
	sem        chan struct{}

	mu     sync.Mutex
	active map[netip.AddrPort]bool
}

// NewPeerPuncher creates a PeerPuncher that sends from sharedBind, the socket
// WireGuard uses, so the NAT mapping it opens is the one WireGuard needs.
func NewPeerPuncher(sharedBind *bind.SharedBind) *PeerPuncher {
	return &PeerPuncher{
		sharedBind: sharedBind,
		duration:   peerPunchDuration,
		interval:   peerPunchInterval,
		sem:        make(chan struct{}, peerPunchConcurrency),
		active:     make(map[netip.AddrPort]bool),
	}
}

// Punch starts sending test packets to endpoint (an ip:port) for a few seconds
// and returns without waiting. It does nothing if endpoint is already being
// punched.
func (p *PeerPuncher) Punch(endpoint string) error {
	addr, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		return fmt.Errorf("invalid endpoint %q: %w", endpoint, err)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active[addr] {
		return nil
	}
	p.active[addr] = true

	go func() {
		defer func() {
			p.mu.Lock()
			delete(p.active, addr)
			p.mu.Unlock()
		}()
		p.sem <- struct{}{}
		defer func() { <-p.sem }()
		p.run(addr)
	}()
	return nil
}

func (p *PeerPuncher) run(addr netip.AddrPort) {
	packet := make([]byte, bind.MagicTestRequestLen)
	copy(packet, bind.MagicTestRequest)
	udpAddr := net.UDPAddrFromAddrPort(addr)

	for deadline := time.Now().Add(p.duration); time.Now().Before(deadline); time.Sleep(p.interval) {
		if p.sharedBind.IsClosed() {
			return
		}
		_, _ = rand.Read(packet[len(bind.MagicTestRequest):])
		// Keep going on errors: the network may be changing right now, which
		// is often why the punch was requested.
		if _, err := p.sharedBind.WriteToUDP(packet, udpAddr); err != nil {
			logger.Debug("Failed to punch peer at %s: %v", addr, err)
		}
	}
}
