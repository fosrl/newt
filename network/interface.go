package network

import (
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"time"

	"github.com/fosrl/newt/logger"
	"github.com/vishvananda/netlink"
)

// ifaFlagNoDAD is IFA_F_NODAD from linux/if_addr.h. Defined here because
// this file also builds on platforms whose x/sys/unix lacks it.
const ifaFlagNoDAD = 0x02

// ConfigureInterface configures a network interface with an IP address and brings it up
func ConfigureInterface(interfaceName string, tunnelIp string, mtu int) error {
	logger.Info("The tunnel IP is: %s", tunnelIp)

	// Parse the IP address and network
	ip, ipNet, err := net.ParseCIDR(tunnelIp)
	if err != nil {
		return fmt.Errorf("invalid IP address: %v", err)
	}

	destinationAddress := ip.String()

	logger.Debug("The destination address is: %s", destinationAddress)

	// network.SetTunnelRemoteAddress() // what does this do?
	if ip.To4() != nil {
		// Convert CIDR mask to dotted decimal format (e.g., 255.255.255.0)
		mask := net.IP(ipNet.Mask).String()
		SetIPv4Settings([]string{destinationAddress}, []string{mask})
	} else {
		prefixLength, _ := ipNet.Mask.Size()
		SetIPv6Settings([]string{destinationAddress}, []string{strconv.Itoa(prefixLength)})
	}
	SetMTU(mtu)

	if interfaceName == "" {
		return nil
	}

	switch runtime.GOOS {
	case "linux":
		return configureLinux(interfaceName, ip, ipNet)
	case "darwin":
		return configureDarwin(interfaceName, ip, ipNet)
	case "windows":
		if err := configureWindows(interfaceName, ip, ipNet); err != nil {
			return err
		}
		// Unlike on Linux and macOS, wireguard-go's Windows TUN does not
		// apply the MTU to the adapter, so it has to be done here.
		configureWindowsIPInterface(interfaceName, mtu)
		return nil
	case "android":
		return nil
	case "ios":
		return nil
	}

	return nil
}

// waitForInterfaceUp polls the network interface until it's up or times out
func waitForInterfaceUp(interfaceName string, expectedIP net.IP, timeout time.Duration) error {
	logger.Info("Waiting for interface %s to be up with IP %s", interfaceName, expectedIP)
	deadline := time.Now().Add(timeout)
	pollInterval := 500 * time.Millisecond

	for time.Now().Before(deadline) {
		// Check if interface exists and is up
		iface, err := net.InterfaceByName(interfaceName)
		if err == nil {
			// Check if interface is up
			if iface.Flags&net.FlagUp != 0 {
				// Check if it has the expected IP
				addrs, err := iface.Addrs()
				if err == nil {
					for _, addr := range addrs {
						ipNet, ok := addr.(*net.IPNet)
						if ok && ipNet.IP.Equal(expectedIP) {
							logger.Info("Interface %s is up with correct IP", interfaceName)
							return nil // Interface is up with correct IP
						}
					}
					logger.Info("Interface %s is up but doesn't have expected IP yet", interfaceName)
				}
			} else {
				logger.Info("Interface %s exists but is not up yet", interfaceName)
			}
		} else {
			logger.Info("Interface %s not found yet: %v", interfaceName, err)
		}

		// Wait before next check
		time.Sleep(pollInterval)
	}

	return fmt.Errorf("timed out waiting for interface %s to be up with IP %s", interfaceName, expectedIP)
}

func FindUnusedUTUN() (string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", fmt.Errorf("failed to list interfaces: %v", err)
	}
	used := make(map[int]bool)
	re := regexp.MustCompile(`^utun(\d+)$`)
	for _, iface := range ifaces {
		if matches := re.FindStringSubmatch(iface.Name); len(matches) == 2 {
			if num, err := strconv.Atoi(matches[1]); err == nil {
				used[num] = true
			}
		}
	}
	// Try utun0 up to utun255.
	for i := 0; i < 256; i++ {
		if !used[i] {
			return fmt.Sprintf("utun%d", i), nil
		}
	}
	return "", fmt.Errorf("no unused utun interface found")
}

func configureDarwin(interfaceName string, ip net.IP, ipNet *net.IPNet) error {
	if NativeConfigDisabled {
		return nil
	}

	logger.Info("Configuring darwin interface: %s", interfaceName)

	prefix, _ := ipNet.Mask.Size()
	ipStr := fmt.Sprintf("%s/%d", ip.String(), prefix)

	// utun is point-to-point: an IPv4 address needs a destination address
	// (its own, as wireguard-go's wg-quick does), an IPv6 one does not.
	cmd := exec.Command("/sbin/ifconfig", interfaceName, "inet", ipStr, ip.String(), "alias")
	if ip.To4() == nil {
		cmd = exec.Command("/sbin/ifconfig", interfaceName, "inet6", ipStr, "alias")
	}
	logger.Info("Running command: %v", cmd)

	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("ifconfig command failed: %v, output: %s", err, out)
	}

	// Bring up the interface
	cmd = exec.Command("/sbin/ifconfig", interfaceName, "up")
	logger.Info("Running command: %v", cmd)

	out, err = cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("ifconfig up command failed: %v, output: %s", err, out)
	}

	return nil
}

func configureLinux(interfaceName string, ip net.IP, ipNet *net.IPNet) error {
	// Get the interface
	link, err := netlink.LinkByName(interfaceName)
	if err != nil {
		return fmt.Errorf("failed to get interface %s: %v", interfaceName, err)
	}

	// Create the IP address attributes
	addr := &netlink.Addr{
		IPNet: &net.IPNet{
			IP:   ip,
			Mask: ipNet.Mask,
		},
	}
	if ip.To4() == nil {
		// Skip duplicate address detection: nothing else can hold an
		// address on a tunnel, and until DAD finishes (about a second) the
		// address is tentative and can't be used as a source.
		addr.Flags = ifaFlagNoDAD
	}

	// Add the IP address to the interface
	if err := netlink.AddrAdd(link, addr); err != nil {
		return fmt.Errorf("failed to add IP address: %v", err)
	}

	// Bring up the interface
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("failed to bring up interface: %v", err)
	}

	return nil
}

// AddSecondaryAddress adds an additional IP address (given as CIDR, e.g. "10.10.0.5/32"
// or "fd00::5/120") to an already-configured interface. It also records the address in
// the shared NetworkSettings (see AddIPv4Address and AddIPv6Address) so mobile
// (iOS/Android) packet-tunnel providers pick it up on their next settings poll - those
// platforms have no OS-level interface to configure directly, so this is the only way
// they learn about the address.
func AddSecondaryAddress(interfaceName string, addr string) error {
	ip, ipNet, err := net.ParseCIDR(addr)
	if err != nil {
		return fmt.Errorf("invalid IP address: %v", err)
	}

	if ip.To4() != nil {
		mask := net.IP(ipNet.Mask).String()
		if err := AddIPv4Address(ip.String(), mask); err != nil {
			return err
		}
	} else {
		prefixLength, _ := ipNet.Mask.Size()
		AddIPv6Address(ip.String(), prefixLength)
	}

	if interfaceName == "" {
		return nil
	}

	switch runtime.GOOS {
	case "linux":
		return configureLinux(interfaceName, ip, ipNet)
	case "darwin":
		return configureDarwin(interfaceName, ip, ipNet)
	case "windows":
		return configureWindows(interfaceName, ip, ipNet)
	default:
		return nil
	}
}

// RemoveSecondaryAddress removes an IP address (given as CIDR) previously added with
// AddSecondaryAddress, including from the shared NetworkSettings used by mobile
// packet-tunnel providers.
func RemoveSecondaryAddress(interfaceName string, addr string) error {
	ip, ipNet, err := net.ParseCIDR(addr)
	if err != nil {
		return fmt.Errorf("invalid IP address: %v", err)
	}

	if ip.To4() != nil {
		RemoveIPv4Address(ip.String())
	} else {
		RemoveIPv6Address(ip.String())
	}

	if interfaceName == "" {
		return nil
	}

	switch runtime.GOOS {
	case "linux":
		return removeLinuxAddress(interfaceName, ip, ipNet)
	case "darwin":
		return removeDarwinAddress(interfaceName, ip, ipNet)
	case "windows":
		return removeWindowsAddress(interfaceName, ip, ipNet)
	default:
		return nil
	}
}

func removeLinuxAddress(interfaceName string, ip net.IP, ipNet *net.IPNet) error {
	link, err := netlink.LinkByName(interfaceName)
	if err != nil {
		return fmt.Errorf("failed to get interface %s: %v", interfaceName, err)
	}

	addr := &netlink.Addr{
		IPNet: &net.IPNet{
			IP:   ip,
			Mask: ipNet.Mask,
		},
	}

	if err := netlink.AddrDel(link, addr); err != nil {
		return fmt.Errorf("failed to remove IP address: %v", err)
	}

	return nil
}

func removeDarwinAddress(interfaceName string, ip net.IP, ipNet *net.IPNet) error {
	if NativeConfigDisabled {
		return nil
	}

	prefix, _ := ipNet.Mask.Size()
	ipStr := fmt.Sprintf("%s/%d", ip.String(), prefix)

	family := "inet"
	if ip.To4() == nil {
		family = "inet6"
	}
	cmd := exec.Command("/sbin/ifconfig", interfaceName, family, ipStr, "-alias")
	logger.Info("Running command: %v", cmd)

	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("ifconfig command failed: %v, output: %s", err, out)
	}

	return nil
}
