//go:build windows

package network

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/fosrl/newt/logger"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func configureWindows(interfaceName string, ip net.IP, ipNet *net.IPNet) error {
	logger.Info("Configuring Windows interface: %s", interfaceName)

	// Get the LUID for the interface
	iface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return fmt.Errorf("failed to get interface %s: %v", interfaceName, err)
	}

	luid, err := winipcfg.LUIDFromIndex(uint32(iface.Index))
	if err != nil {
		return fmt.Errorf("failed to get LUID for interface %s: %v", interfaceName, err)
	}

	// Create the IP address prefix
	maskBits, _ := ipNet.Mask.Size()

	// Ensure we convert to the correct IP version (IPv4 vs IPv6)
	var addr netip.Addr
	if ip4 := ip.To4(); ip4 != nil {
		// IPv4 address
		addr, _ = netip.AddrFromSlice(ip4)
	} else {
		// IPv6 address
		addr, _ = netip.AddrFromSlice(ip)
	}
	if !addr.IsValid() {
		return fmt.Errorf("failed to convert IP address")
	}
	prefix := netip.PrefixFrom(addr, maskBits)

	// Add the IP address to the interface
	logger.Info("Adding IP address %s to interface %s", prefix.String(), interfaceName)
	err = luid.AddIPAddress(prefix)
	if err != nil {
		return fmt.Errorf("failed to add IP address: %v", err)
	}

	// This was required when we were using the subprocess "netsh" command to bring up the interface.
	// With the winipcfg library, the interface should already be up after adding the IP so we dont
	// need this step anymore as far as I can tell.

	// // Wait for the interface to be up and have the correct IP
	// err = waitForInterfaceUp(interfaceName, ip, 30*time.Second)
	// if err != nil {
	// 	return fmt.Errorf("interface did not come up within timeout: %v", err)
	// }

	return nil
}

// configureWindowsIPInterface sets the MTU on the adapter and turns off router
// discovery, DHCPv6 and duplicate address detection, none of which apply to a
// tunnel. Without it the adapter keeps the Wintun default MTU of 65535.
// Failures are only logged because the tunnel still passes traffic without
// these settings.
func configureWindowsIPInterface(interfaceName string, mtu int) {
	iface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		logger.Warn("Failed to get interface %s: %v", interfaceName, err)
		return
	}

	luid, err := winipcfg.LUIDFromIndex(uint32(iface.Index))
	if err != nil {
		logger.Warn("Failed to get LUID for interface %s: %v", interfaceName, err)
		return
	}

	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		name := "IPv4"
		if family == windows.AF_INET6 {
			name = "IPv6"
		}

		ipif, err := luid.IPInterface(family)
		if err != nil {
			// The host may have this address family disabled
			logger.Debug("No %s settings for interface %s: %v", name, interfaceName, err)
			continue
		}

		ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
		ipif.DadTransmits = 0
		ipif.ManagedAddressConfigurationSupported = false
		ipif.OtherStatefulConfigurationSupported = false

		// Windows rejects an IPv6 MTU below 1280
		if mtu > 0 && (family == windows.AF_INET || mtu >= 1280) {
			ipif.NLMTU = uint32(mtu)
		}

		if err := ipif.Set(); err != nil {
			logger.Warn("Failed to set %s settings on interface %s: %v", name, interfaceName, err)
		}
	}
}

func removeWindowsAddress(interfaceName string, ip net.IP, ipNet *net.IPNet) error {
	iface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return fmt.Errorf("failed to get interface %s: %v", interfaceName, err)
	}

	luid, err := winipcfg.LUIDFromIndex(uint32(iface.Index))
	if err != nil {
		return fmt.Errorf("failed to get LUID for interface %s: %v", interfaceName, err)
	}

	maskBits, _ := ipNet.Mask.Size()

	var addr netip.Addr
	if ip4 := ip.To4(); ip4 != nil {
		addr, _ = netip.AddrFromSlice(ip4)
	} else {
		addr, _ = netip.AddrFromSlice(ip)
	}
	if !addr.IsValid() {
		return fmt.Errorf("failed to convert IP address")
	}
	prefix := netip.PrefixFrom(addr, maskBits)

	logger.Info("Removing IP address %s from interface %s", prefix.String(), interfaceName)
	if err := luid.DeleteIPAddress(prefix); err != nil {
		return fmt.Errorf("failed to remove IP address: %v", err)
	}

	return nil
}
