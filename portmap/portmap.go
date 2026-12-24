// Package portmap asks the local router to forward a UDP port to this host,
// using PCP, NAT-PMP or UPnP, whichever the router supports.
package portmap

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/network"
	"github.com/fosrl/newt/util"
)

const (
	// leaseDuration is how long a mapping is requested for. A host that
	// disappears without releasing it leaves the port open that long at most.
	leaseDuration = 2 * time.Hour
	// maxRenewInterval keeps renewals frequent enough that a mapping lost to a
	// router reboot comes back soon.
	maxRenewInterval = 20 * time.Minute
	minRenewInterval = time.Minute
	// A failed request is retried after minRetryInterval, doubling up to
	// maxRetryInterval. A network change retries at once.
	minRetryInterval = time.Minute
	maxRetryInterval = 30 * time.Minute
	releaseTimeout   = 2 * time.Second
	requestTimeout   = 15 * time.Second
)

var (
	errUnsupported = errors.New("not supported by the router")
	// errNotPublic means the router maps ports, but is itself behind NAT.
	errNotPublic = errors.New("the router's external address is not public")
)

// mapping is a port forward the router granted.
type mapping struct {
	external netip.AddrPort
	lifetime time.Duration
	protocol string
	release  func(ctx context.Context) error
}

// target is what to forward to, and what the router may be asked with.
type target struct {
	gateway netip.Addr
	local   netip.Addr
	port    uint16
	// external is the port to ask for: the one granted before, or port
	external uint16
	// nonce identifies this host's PCP mapping, so it must not change
	nonce [12]byte
}

// protocol asks a router for a mapping, or renews the one it has.
type protocol struct {
	name    string
	request func(ctx context.Context, t target) (*mapping, error)
}

// Mapper keeps one UDP port mapped for as long as Run is running.
type Mapper struct {
	port      uint16
	onChange  func(external netip.AddrPort)
	nonce     [12]byte
	protocols []protocol
	// route returns the gateway and the local address used to reach it
	route func() (gateway, local netip.Addr, err error)
}

// New creates a Mapper for port. onChange is called with the public ip:port that
// reaches it whenever that changes, and with an invalid one when it is lost.
func New(port uint16, onChange func(external netip.AddrPort)) *Mapper {
	m := &Mapper{
		port:     port,
		onChange: onChange,
		protocols: []protocol{
			{"PCP", requestPCP},
			{"NAT-PMP", requestNATPMP},
			{"UPnP", requestUPnP},
		},
		route: defaultRoute,
	}
	_, _ = rand.Read(m.nonce[:])
	return m
}

// Run requests the mapping and renews it until ctx is done, then releases it.
func (m *Mapper) Run(ctx context.Context) {
	networkChanged := make(chan struct{}, 1)
	if err := network.WatchRouteChanges(ctx, func() {
		select {
		case networkChanged <- struct{}{}:
		default:
		}
	}); err != nil {
		logger.Debug("Port mapping won't notice network changes until the next renewal: %v", err)
	}

	var current *mapping
	var gateway, local netip.Addr
	retry := minRetryInterval
	for {
		newGateway, newLocal, err := m.route()
		if newGateway != gateway || newLocal != local {
			// The old router can't be reached to release its mapping
			gateway, local = newGateway, newLocal
			m.set(&current, nil)
			retry = minRetryInterval
		}

		if err == nil {
			var granted *mapping
			granted, err = m.request(ctx, gateway, local, current)
			if ctx.Err() == nil {
				m.set(&current, granted)
			} else if granted != nil {
				current = granted
			}
		}
		var wait time.Duration
		if err != nil {
			logger.Debug("No port mapping for UDP port %d: %v", m.port, err)
			wait = retry
			retry = min(retry*2, maxRetryInterval)
		} else {
			wait = min(max(current.lifetime/2, minRenewInterval), maxRenewInterval)
			retry = minRetryInterval
		}

		if !m.wait(ctx, wait, networkChanged, gateway, local) {
			break
		}
	}

	if current != nil {
		releaseCtx, cancel := context.WithTimeout(context.Background(), releaseTimeout)
		defer cancel()
		if err := current.release(releaseCtx); err != nil {
			logger.Debug("Failed to release port mapping %s: %v", current.external, err)
		}
	}
}

// wait returns true once d has passed or the route to the router has changed,
// or false when ctx is done.
func (m *Mapper) wait(ctx context.Context, d time.Duration, networkChanged <-chan struct{}, gateway, local netip.Addr) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return true
		case <-networkChanged:
			// Most changes (a container starting) don't concern the router
			if newGateway, newLocal, _ := m.route(); newGateway != gateway || newLocal != local {
				return true
			}
		}
	}
}

// set replaces the current mapping and reports a changed address.
func (m *Mapper) set(current **mapping, next *mapping) {
	var before, after netip.AddrPort
	if *current != nil {
		before = (*current).external
	}
	if next != nil {
		after = next.external
	}
	*current = next
	if before == after {
		return
	}
	if next != nil {
		logger.Info("Router forwards %s to UDP port %d (%s)", after, m.port, next.protocol)
	} else {
		logger.Info("Port mapping %s is gone", before)
	}
	m.onChange(after)
}

// request asks the router for a mapping with each protocol in turn, starting with
// the one that worked last.
func (m *Mapper) request(ctx context.Context, gateway, local netip.Addr, current *mapping) (*mapping, error) {
	if util.IsPublicIPv4(local) {
		return nil, fmt.Errorf("%s is already public", local)
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()

	t := target{gateway: gateway, local: local, port: m.port, external: m.port, nonce: m.nonce}
	protocols := m.protocols
	if current != nil {
		t.external = current.external.Port()
		for i, p := range m.protocols {
			if p.name == current.protocol {
				protocols = append([]protocol{p}, append(append([]protocol{}, m.protocols[:i]...), m.protocols[i+1:]...)...)
			}
		}
	}

	var errs []error
	for _, p := range protocols {
		granted, err := p.request(ctx, t)
		if err == nil {
			granted.protocol = p.name
			if util.IsPublicIPv4(granted.external.Addr()) {
				return granted, nil
			}
			// Another protocol would reach the same router
			_ = granted.release(ctx)
			return nil, fmt.Errorf("%s: %w: %s", p.name, errNotPublic, granted.external.Addr())
		}
		errs = append(errs, fmt.Errorf("%s: %w", p.name, err))
	}
	return nil, errors.Join(errs...)
}

func defaultRoute() (gateway, local netip.Addr, err error) {
	gateway, err = network.DefaultIPv4Gateway()
	if err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	local, err = localAddrTo(netip.AddrPortFrom(gateway, pmpPort))
	if err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	return gateway, local, nil
}

// localAddrTo returns the address this host sends to remote from. Nothing is sent.
func localAddrTo(remote netip.AddrPort) (netip.Addr, error) {
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(remote))
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap(), nil
}
