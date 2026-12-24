package clients

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/network"
	"github.com/fosrl/newt/portmap"
)

const (
	// localEndpointsRefreshInterval is how often this site's endpoints are
	// looked up again without a network change.
	localEndpointsRefreshInterval = 5 * time.Minute
	portMappingStopTimeout        = 3 * time.Second
)

// directEndpoints finds the endpoints clients can try to reach this site at,
// besides the one Pangolin sees its hole punches come from.
type directEndpoints struct {
	mu       sync.Mutex
	ipv6     netip.AddrPort // address peers see this site at over IPv6
	mapped   netip.AddrPort // address the router forwards to this site
	reported []string       // what Pangolin was last sent

	watching bool
	refresh  chan struct{}
	ctx      context.Context
	cancel   context.CancelFunc
	mapping  chan struct{} // closed once the port mapping is released
}

// contextLocked returns the context the background work runs under.
func (d *directEndpoints) contextLocked() context.Context {
	if d.ctx == nil {
		d.ctx, d.cancel = context.WithCancel(context.Background())
		d.refresh = make(chan struct{}, 1)
	}
	return d.ctx
}

// StartPortMapping keeps the clients' WireGuard port forwarded on the router, if
// it supports that, until the service is closed.
func (s *WireGuardService) StartPortMapping() {
	d := &s.direct
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.mapping != nil {
		return
	}
	ctx := d.contextLocked()
	d.mapping = make(chan struct{})
	mapper := portmap.New(s.Port, func(external netip.AddrPort) {
		d.mu.Lock()
		d.mapped = external
		d.mu.Unlock()
		d.requestRefresh()
	})
	go func() {
		defer close(d.mapping)
		mapper.Run(ctx)
	}()
}

func (d *directEndpoints) requestRefresh() {
	select {
	case d.refresh <- struct{}{}:
	default:
	}
}

// watchLocalEndpoints looks up the site's IPv6 endpoint now, and from then on
// tells Pangolin when any of the site's endpoints change.
func (s *WireGuardService) watchLocalEndpoints() {
	d := &s.direct
	d.mu.Lock()
	defer d.mu.Unlock()
	ctx := d.contextLocked()
	d.requestRefresh()
	if d.watching || ctx.Err() != nil {
		return
	}
	d.watching = true

	if err := network.WatchRouteChanges(ctx, d.requestRefresh); err != nil {
		logger.Debug("Local endpoints will only be checked every %v: %v", localEndpointsRefreshInterval, err)
	}
	go func() {
		ticker := time.NewTicker(localEndpointsRefreshInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-d.refresh:
			case <-ticker.C:
			}
			s.refreshLocalEndpoints(ctx)
		}
	}()
}

func (s *WireGuardService) refreshLocalEndpoints(ctx context.Context) {
	d := &s.direct
	ipv6, _ := s.holePunchManager.PublicIPv6Endpoint(ctx)
	if ctx.Err() != nil {
		return
	}
	d.mu.Lock()
	if ipv6 != d.ipv6 && ipv6.IsValid() {
		logger.Info("Clients can try to reach this site over IPv6 at %s", ipv6)
	}
	d.ipv6 = ipv6
	reported := d.reported
	d.mu.Unlock()

	endpoints := s.localEndpoints()
	if slices.Equal(endpoints, reported) {
		return
	}
	// Older servers ignore this and keep what the last get-config sent
	if err := s.client.SendMessage("newt/wg/local-endpoints", map[string]interface{}{"localEndpoints": endpoints}); err != nil {
		// Reconnecting sends them again
		logger.Debug("Failed to send changed local endpoints: %v", err)
		return
	}
	d.mu.Lock()
	d.reported = endpoints
	d.mu.Unlock()
}

// takeLocalEndpoints returns the site's endpoints to send with a get-config.
func (s *WireGuardService) takeLocalEndpoints() []string {
	endpoints := s.localEndpoints()
	s.direct.mu.Lock()
	defer s.direct.mu.Unlock()
	s.direct.reported = endpoints
	return endpoints
}

func (s *WireGuardService) localEndpoints() []string {
	s.direct.mu.Lock()
	ipv6, mapped := s.direct.ipv6, s.direct.mapped
	s.direct.mu.Unlock()

	discovered := network.GetLocalEndpoints(s.Port, s.interfaceName, s.localEndpointInterfaces)
	if len(s.localEndpointInterfaces) > 0 && ipv6.IsValid() && !slices.Contains(discovered, ipv6.String()) &&
		slices.Contains(network.GetLocalEndpoints(s.Port, s.interfaceName, nil), ipv6.String()) {
		// It belongs to an interface the user left out
		ipv6 = netip.AddrPort{}
	}
	return network.MergeLocalEndpoints(
		network.AddPublicEndpoints(discovered, ipv6, mapped),
		s.extraLocalEndpoints,
		s.Port,
	)
}

// stopDirectEndpoints stops the background work and waits for the router to be
// asked to remove the port mapping.
func (s *WireGuardService) stopDirectEndpoints() {
	d := &s.direct
	d.mu.Lock()
	if d.cancel != nil {
		d.cancel()
	}
	mapping := d.mapping
	d.mu.Unlock()
	if mapping == nil {
		return
	}
	select {
	case <-mapping:
	case <-time.After(portMappingStopTimeout):
	}
}
