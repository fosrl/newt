//go:build !linux && !windows

package network

import "net/netip"

func defaultIPv4Gateway() (netip.Addr, error) {
	return netip.Addr{}, ErrNoPhysicalRoute
}
