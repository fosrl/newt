package util

import (
	"net"
	"net/netip"
	"runtime"
)

// translatedIPv4Prefix is 192.0.0.0/29 (RFC 7335), the range a host's own
// side of an IPv4-over-IPv6 translator or tunnel gets its IPv4 address from:
// a 464XLAT CLAT (Android's clatd uses 192.0.0.4, Apple's CLAT another
// address in the range) or a DS-Lite B4 element (192.0.0.2). IPv4 traffic
// from such an address is carried over the network's IPv6 and translated or
// decapsulated by the carrier, usually behind carrier-grade NAT.
var translatedIPv4Prefix = netip.MustParsePrefix("192.0.0.0/29")

// routeSource reports whether this host has a route to ip and, if so, the
// local address it would send from, by connecting (not sending on) a UDP
// socket of ip's family. connect() on a UDP socket only does a route lookup
// and source address selection, so nothing goes on the wire.
func routeSource(ip net.IP) (netip.Addr, bool) {
	network := "udp6"
	if ip.To4() != nil {
		network = "udp4"
	}
	conn, err := net.DialUDP(network, nil, &net.UDPAddr{IP: ip, Port: 53})
	if err != nil {
		return netip.Addr{}, false
	}
	defer conn.Close()
	var src netip.Addr
	if la, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		src = la.AddrPort().Addr().Unmap()
	}
	return src, true
}

// probeRoute is routeSource, swappable in tests.
var probeRoute = routeSource

// HasRoute reports whether this host currently has a route to ip.
func HasRoute(ip net.IP) bool {
	_, ok := probeRoute(ip)
	return ok
}

// demoteTranslatedIPv4 is whether IPv4 reached through a CLAT or DS-Lite
// (see translatedIPv4Prefix) ranks below native IPv6. Not on Windows: olm
// binds its shared socket IPv4-only there (see olm's sharedBindNetwork), so
// it could not send to the IPv6 address this would pick.
var demoteTranslatedIPv4 = runtime.GOOS != "windows"

// isTranslatedIPv4 reports whether src, the local address of an IPv4 route,
// belongs to a CLAT or DS-Lite.
func isTranslatedIPv4(src netip.Addr) bool {
	return src.IsValid() && translatedIPv4Prefix.Contains(src.Unmap())
}

// orderCandidates deduplicates ips and orders them by preference:
//
//  1. IPv4 with a native route
//  2. IPv6 with a route
//  3. IPv4 whose route goes through a CLAT or DS-Lite (see
//     translatedIPv4Prefix); on Windows these rank with group 1
//  4. IPv4 without a route
//  5. IPv6 without a route
//
// Order within each group is kept.
//
// The first entry is the address every single-address caller uses (the
// WireGuard endpoint) and the one hole punching sends to first, so both reach
// an exit node over the same address family. That matters because the NAT
// mapping, and so the source address gerbil sees and reports to Pangolin, is
// different per family; mixing families makes the reported endpoint flip.
//
// Native IPv4 stays preferred whenever it is routable, which keeps today's
// behavior on IPv4 and dual-stack networks. An IPv6-only network has no IPv4
// route, or only one through a CLAT (most mobile carriers), so it gets the
// exit node's AAAA address and connects natively over IPv6 instead of through
// the carrier's translator. When the exit node has no AAAA record nothing
// changes: its IPv4 address is still first. Unrouted addresses are kept last
// rather than dropped: on an IPv6-only network with NAT64, the shared bind
// rewrites an IPv4 destination to its synthesized IPv6 form, so an A-only
// endpoint still works there.
func orderCandidates(ips []net.IP) []net.IP {
	seen := make(map[string]bool, len(ips))
	var v4Native, v6Routed, v4Translated, v4Other, v6Other []net.IP
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		key := ip.String()
		if seen[key] {
			continue
		}
		seen[key] = true

		isV4 := ip.To4() != nil
		src, routed := probeRoute(ip)
		switch {
		case isV4 && routed && demoteTranslatedIPv4 && isTranslatedIPv4(src):
			v4Translated = append(v4Translated, ip)
		case isV4 && routed:
			v4Native = append(v4Native, ip)
		case routed:
			v6Routed = append(v6Routed, ip)
		case isV4:
			v4Other = append(v4Other, ip)
		default:
			v6Other = append(v6Other, ip)
		}
	}

	ordered := make([]net.IP, 0, len(seen))
	ordered = append(ordered, v4Native...)
	ordered = append(ordered, v6Routed...)
	ordered = append(ordered, v4Translated...)
	ordered = append(ordered, v4Other...)
	ordered = append(ordered, v6Other...)
	return ordered
}

// Public addresses RouteFamilies probes. Only a route lookup happens; nothing
// is sent to them.
var (
	familyProbeIPv4 = net.IPv4(1, 1, 1, 1)
	familyProbeIPv6 = net.ParseIP("2606:4700:4700::1111")
)

// Families describes which address families this host can currently reach
// the internet over. Comparable, so a caller can tell when it changes.
type Families struct {
	IPv4 bool
	// IPv4Translated is set when IPv4 goes through a CLAT or DS-Lite.
	IPv4Translated bool
	IPv6           bool
}

// RouteFamilies reports the address families this host currently has
// internet routes for. It costs two socket creations, so a caller can poll it
// to notice a network change that should re-pick endpoint addresses (see
// orderCandidates).
func RouteFamilies() Families {
	var f Families
	if src, ok := probeRoute(familyProbeIPv4); ok {
		f.IPv4 = true
		f.IPv4Translated = isTranslatedIPv4(src)
	}
	_, f.IPv6 = probeRoute(familyProbeIPv6)
	return f
}

// IPv6Source returns the local address this host currently sends internet
// traffic from over IPv6, if it has an IPv6 route.
func IPv6Source() (netip.Addr, bool) {
	return probeRoute(familyProbeIPv6)
}

// IsPublicIPv6 reports whether addr is an IPv6 address other hosts on the
// internet could reach: not a private (fc00::/7), link-local or IPv4-mapped
// one, and not an IPv4 address behind the well-known NAT64 prefix.
func IsPublicIPv6(addr netip.Addr) bool {
	return addr.Is6() && !addr.Is4In6() && addr.IsGlobalUnicast() && !addr.IsPrivate() &&
		!nat64WellKnownPrefix.Contains(addr)
}

var nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")

// sharedIPv4Prefix is 100.64.0.0/10 (RFC 6598), used behind carrier-grade NAT.
var sharedIPv4Prefix = netip.MustParsePrefix("100.64.0.0/10")

// IsPublicIPv4 reports whether addr is an IPv4 address other hosts on the
// internet could reach.
func IsPublicIPv4(addr netip.Addr) bool {
	return addr.Is4() && addr.IsGlobalUnicast() && !addr.IsPrivate() &&
		!sharedIPv4Prefix.Contains(addr) && !translatedIPv4Prefix.Contains(addr)
}
