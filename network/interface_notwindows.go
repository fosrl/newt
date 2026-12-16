//go:build !windows

package network

import (
	"fmt"
	"net"
)

func configureWindows(interfaceName string, ip net.IP, ipNet *net.IPNet) error {
	return fmt.Errorf("configureWindows called on non-Windows platform")
}

func configureWindowsIPInterface(interfaceName string, mtu int) {}

func removeWindowsAddress(interfaceName string, ip net.IP, ipNet *net.IPNet) error {
	return fmt.Errorf("removeWindowsAddress called on non-Windows platform")
}
