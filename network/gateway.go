package network

import (
	"fmt"
	"net/netip"
	"runtime"
)

// DefaultIPv4Gateway returns the router of this host's IPv4 default route.
func DefaultIPv4Gateway() (netip.Addr, error) {
	if runtime.GOOS == "darwin" {
		route, err := darwinRouteGet("default")
		if err != nil {
			return netip.Addr{}, err
		}
		gateway, err := netip.ParseAddr(route.gateway)
		if err != nil || !gateway.Is4() {
			return netip.Addr{}, fmt.Errorf("%w: default route gateway %q", ErrNoPhysicalRoute, route.gateway)
		}
		return gateway, nil
	}
	return defaultIPv4Gateway()
}
