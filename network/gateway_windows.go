package network

import (
	"net/netip"
	"slices"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func defaultIPv4Gateway() (netip.Addr, error) {
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return netip.Addr{}, err
	}
	// Not another VPN's 0.0.0.0/1, which would otherwise be the best match
	routes = slices.DeleteFunc(routes, func(r winipcfg.MibIPforwardRow2) bool {
		return r.DestinationPrefix.PrefixLength != 0
	})
	route, err := windowsBypassNextHop(routes, netip.IPv4Unspecified(), "")
	if err != nil {
		return netip.Addr{}, err
	}
	gateway := route.NextHop.Addr()
	if gateway.IsUnspecified() {
		return netip.Addr{}, ErrNoPhysicalRoute // on-link, no router
	}
	return gateway, nil
}
