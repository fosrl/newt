package network

import (
	"net/netip"

	"github.com/vishvananda/netlink"
)

func defaultIPv4Gateway() (netip.Addr, error) {
	routes, err := netlink.RouteList(nil, netlink.FAMILY_V4)
	if err != nil {
		return netip.Addr{}, err
	}
	var best netip.Addr
	bestPriority := 0
	for _, route := range routes {
		if route.Dst != nil {
			if ones, _ := route.Dst.Mask.Size(); ones != 0 {
				continue
			}
		}
		gw := route.Gw
		if gw == nil && len(route.MultiPath) > 0 {
			gw = route.MultiPath[0].Gw
		}
		gateway, ok := netip.AddrFromSlice(gw.To4())
		if !ok {
			continue
		}
		if !best.IsValid() || route.Priority < bestPriority {
			best, bestPriority = gateway, route.Priority
		}
	}
	if !best.IsValid() {
		return netip.Addr{}, ErrNoPhysicalRoute
	}
	return best, nil
}
