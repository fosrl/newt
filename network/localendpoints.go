package network

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/util"
)

// Interface name patterns used to rank candidate local endpoints. Interfaces
// matching physicalInterfacePatterns are tried first, interfaces matching
// virtualInterfacePatterns (container/VPN/hypervisor bridges and the like)
// are tried last, and everything else falls in between.
var (
	physicalInterfacePatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)^eth\d+$`),
		regexp.MustCompile(`(?i)^en\d+$`),
		regexp.MustCompile(`(?i)^eno\d+$`),
		regexp.MustCompile(`(?i)^ens\d+$`),
		regexp.MustCompile(`(?i)^enp\d+s\d+`),
		regexp.MustCompile(`(?i)^wlan\d*$`),
		regexp.MustCompile(`(?i)^wlp\d+s\d+`),
		regexp.MustCompile(`(?i)^wl\d+$`),
		regexp.MustCompile(`(?i)ethernet`),
		regexp.MustCompile(`(?i)wi-?fi`),
		regexp.MustCompile(`(?i)wireless`),
	}

	virtualInterfacePatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)docker`),
		regexp.MustCompile(`(?i)podman`),
		regexp.MustCompile(`(?i)^veth`),
		regexp.MustCompile(`(?i)^virbr`),
		regexp.MustCompile(`(?i)vmnet`),
		regexp.MustCompile(`(?i)vboxnet`),
		regexp.MustCompile(`(?i)virtualbox`),
		regexp.MustCompile(`(?i)^vbox`),
		regexp.MustCompile(`(?i)vmware`),
		regexp.MustCompile(`(?i)hyper-?v`),
		regexp.MustCompile(`(?i)vethernet`),
		regexp.MustCompile(`(?i)npcap`),
		regexp.MustCompile(`(?i)^tun\d*$`),
		regexp.MustCompile(`(?i)^tap\d*$`),
		regexp.MustCompile(`(?i)^wg\d*$`),
		regexp.MustCompile(`(?i)^utun\d*$`),
		regexp.MustCompile(`(?i)zerotier`),
		regexp.MustCompile(`(?i)^zt`),
		regexp.MustCompile(`(?i)tailscale`),
		regexp.MustCompile(`(?i)^ppp\d*$`),
		regexp.MustCompile(`(?i)bridge`),
		regexp.MustCompile(`(?i)^br-`),
		regexp.MustCompile(`(?i)^br\d+$`),
		regexp.MustCompile(`(?i)^cni`),
		regexp.MustCompile(`(?i)flannel`),
		regexp.MustCompile(`(?i)weave`),
		regexp.MustCompile(`(?i)kube`),
		regexp.MustCompile(`(?i)isatap`),
		regexp.MustCompile(`(?i)teredo`),
		regexp.MustCompile(`(?i)bluetooth`),
		regexp.MustCompile(`(?i)^awdl\d*$`),
		regexp.MustCompile(`(?i)^llw\d*$`),
		regexp.MustCompile(`(?i)p2p`),
	}
)

const (
	scorePhysical = 0
	scoreUnknown  = 10
	scoreVirtual  = 20
)

// interfaceScore ranks an interface name by how likely it is to be a
// real, usable network interface. Lower scores are tried first.
func interfaceScore(name string) int {
	for _, re := range physicalInterfacePatterns {
		if re.MatchString(name) {
			return scorePhysical
		}
	}
	for _, re := range virtualInterfacePatterns {
		if re.MatchString(name) {
			return scoreVirtual
		}
	}
	return scoreUnknown
}

// GetLocalEndpoints returns "ip:port" strings (bracketed for IPv6, e.g.
// "[fe80::1]:51820") for every usable, non-loopback IP address bound to a
// network interface on this host. The list is ordered with interfaces most
// likely to be a genuine host network (wired/Wi-Fi) first, and interfaces
// that are typically synthetic (Docker, VPN tunnels, hypervisor bridges,
// etc.) last, so callers should try the results roughly in order.
//
// excludeInterface, if non-empty, is skipped entirely - this is normally the
// name of our own WireGuard/TUN interface, whose address is the tunnel IP
// and not a useful endpoint to advertise.
//
// allowedInterfaces, if non-empty, restricts the result to only those
// interface names (an allowlist), letting callers report a single known-good
// interface instead of every candidate on the host.
//
// If interfaces cannot be enumerated (e.g. insufficient OS permissions),
// an info message is logged and an empty slice is returned.
func GetLocalEndpoints(port uint16, excludeInterface string, allowedInterfaces []string) []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		logger.Info("Unable to enumerate local network interfaces, localEndpoints will not be reported: %v", err)
		return nil
	}

	var allowedSet map[string]struct{}
	if len(allowedInterfaces) > 0 {
		allowedSet = make(map[string]struct{}, len(allowedInterfaces))
		for _, name := range allowedInterfaces {
			allowedSet[name] = struct{}{}
		}
	}

	type candidate struct {
		score int
		ip    string
	}
	var candidates []candidate

	for _, iface := range ifaces {
		if excludeInterface != "" && iface.Name == excludeInterface {
			continue
		}
		if allowedSet != nil {
			if _, ok := allowedSet[iface.Name]; !ok {
				continue
			}
		}
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			logger.Debug("Unable to read addresses for interface %s: %v", iface.Name, err)
			continue
		}

		baseScore := interfaceScore(iface.Name)

		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
				continue
			}
			if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
				// Link-local addresses (169.254.0.0/16, fe80::/10) aren't
				// routable off the local segment, so they're never a
				// reachable endpoint for a peer.
				continue
			}

			candidates = append(candidates, candidate{score: baseScore, ip: ip.String()})
		}
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].score < candidates[j].score
	})

	portStr := strconv.Itoa(int(port))
	endpoints := make([]string, 0, len(candidates))
	for _, c := range candidates {
		endpoints = append(endpoints, net.JoinHostPort(c.ip, portStr))
	}
	return endpoints
}

// ParseLocalEndpoint validates a user-supplied local endpoint and returns it
// in canonical "ip:port" form (bracketed for IPv6). It accepts either a bare
// IP address ("192.168.1.10", "fd00::1", "[fd00::1]") or an IP with a port
// ("192.168.1.10:51820", "[fd00::1]:51820"); a bare IP gets defaultPort.
// Hostnames are not accepted since peers need a literal address to dial.
func ParseLocalEndpoint(s string, defaultPort uint16) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("empty endpoint")
	}

	if addr, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")); err == nil {
		return netip.AddrPortFrom(addr.Unmap(), defaultPort).String(), nil
	}

	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return "", fmt.Errorf("invalid endpoint %q: must be an IP address or IP:port", s)
	}
	if ap.Port() == 0 {
		return "", fmt.Errorf("invalid endpoint %q: port must be between 1 and 65535", s)
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String(), nil
}

// MergeLocalEndpoints prepends the user-supplied extra endpoints (resolved
// with ParseLocalEndpoint, so bare IPs get port) to the discovered list,
// dropping duplicates. Explicitly configured endpoints come first since the
// user has asserted the site is reachable there. Invalid entries are logged
// and skipped (they are normally rejected earlier, at config load).
func MergeLocalEndpoints(discovered []string, extra []string, port uint16) []string {
	if len(extra) == 0 {
		return discovered
	}

	merged := make([]string, 0, len(extra)+len(discovered))
	seen := make(map[string]struct{}, len(extra)+len(discovered))
	add := func(ep string) {
		if _, ok := seen[ep]; ok {
			return
		}
		seen[ep] = struct{}{}
		merged = append(merged, ep)
	}

	for _, e := range extra {
		ep, err := ParseLocalEndpoint(e, port)
		if err != nil {
			logger.Warn("Ignoring configured local endpoint: %v", err)
			continue
		}
		add(ep)
	}
	for _, ep := range discovered {
		add(ep)
	}
	return merged
}

// AddPublicEndpoints adds this host's public endpoints to the discovered ones:
// ipv6, the address peers see it at over IPv6, and mapped, an address the router
// forwards to it. Either may be invalid if there is none.
//
// ipv6 goes before the host's other public IPv6 addresses. Replies are sent from
// that address, so a peer that tries another one may have its firewall drop the
// answer. mapped goes last, since it only helps peers outside the local network.
func AddPublicEndpoints(discovered []string, ipv6, mapped netip.AddrPort) []string {
	endpoints := slices.Clone(discovered)
	if ipv6.IsValid() {
		endpoints = slices.DeleteFunc(endpoints, func(ep string) bool { return ep == ipv6.String() })
		at := slices.IndexFunc(endpoints, isPublicIPv6Endpoint)
		if at < 0 {
			at = len(endpoints)
		}
		endpoints = slices.Insert(endpoints, at, ipv6.String())
	}
	if mapped.IsValid() && !slices.Contains(endpoints, mapped.String()) {
		endpoints = append(endpoints, mapped.String())
	}
	return endpoints
}

func isPublicIPv6Endpoint(endpoint string) bool {
	ap, err := netip.ParseAddrPort(endpoint)
	return err == nil && util.IsPublicIPv6(ap.Addr())
}
