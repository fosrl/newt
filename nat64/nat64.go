// Package nat64 holds the NAT64 prefix (RFC 6052) of the network the host is
// on, so code that only knows a peer's IPv4 address can still reach it from an
// IPv6-only network.
//
// On such networks (common on cellular) a raw IPv4 socket has no route, and
// IPv4 destinations must be translated to an IPv6 address inside the
// network's NAT64 prefix. Apple's getaddrinfo does that synthesis for
// NSURLSession and friends, but sockets opened by Go never go through it, so
// the platform layer discovers the prefix and hands it to Set.
package nat64

import (
	"net/netip"
	"sync/atomic"
)

// wellKnownIPv4 is the address that ipv4only.arpa resolves to (RFC 7050).
// Platforms discover the prefix by asking the OS to synthesize an IPv6
// address for it; see PrefixFromSynthesized.
var wellKnownIPv4 = netip.AddrFrom4([4]byte{192, 0, 0, 170})

// validLengths are the prefix lengths RFC 6052 section 2.2 allows, most
// common first.
var validLengths = []int{96, 64, 56, 48, 40, 32}

var current atomic.Pointer[netip.Prefix]

// Set stores the network's NAT64 prefix. An invalid prefix clears it, which
// is the state on any network with native IPv4.
func Set(p netip.Prefix) {
	if !p.IsValid() {
		current.Store(nil)
		return
	}
	p = p.Masked()
	current.Store(&p)
}

// Current returns the stored prefix, or an invalid prefix when there is none.
func Current() netip.Prefix {
	if p := current.Load(); p != nil {
		return *p
	}
	return netip.Prefix{}
}

// WellKnownIPv4 returns 192.0.0.170, the address to synthesize when probing
// for the prefix.
func WellKnownIPv4() netip.Addr {
	return wellKnownIPv4
}

// PrefixFromSynthesized returns the NAT64 prefix that synth was built from,
// given that it is the synthesized form of 192.0.0.170. It reports false when
// synth is not a synthesized address (for example an IPv4 or IPv4-mapped
// result on a network that has IPv4).
func PrefixFromSynthesized(synth netip.Addr) (netip.Prefix, bool) {
	if !synth.Is6() || synth.Is4In6() {
		return netip.Prefix{}, false
	}
	for _, bits := range validLengths {
		p := netip.PrefixFrom(synth, bits).Masked()
		if v4, ok := extract(p, synth); ok && v4 == wellKnownIPv4 {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// Synthesize returns the IPv6 address that reaches v4 through the stored
// prefix. It reports false when there is no prefix or v4 is not a global
// unicast IPv4 address (NAT64 cannot reach private or special-purpose
// ranges, RFC 6052 section 3.1).
func Synthesize(v4 netip.Addr) (netip.Addr, bool) {
	p := Current()
	if !p.IsValid() {
		return netip.Addr{}, false
	}
	v4 = v4.Unmap()
	if !v4.Is4() || !translatable(v4) {
		return netip.Addr{}, false
	}
	return embed(p, v4), true
}

// SynthesizeAddrPort is Synthesize for an address and port. It returns ap
// unchanged when there is nothing to translate.
func SynthesizeAddrPort(ap netip.AddrPort) netip.AddrPort {
	if synth, ok := Synthesize(ap.Addr()); ok {
		return netip.AddrPortFrom(synth, ap.Port())
	}
	return ap
}

// Unsynthesize maps an address inside the stored prefix back to the IPv4
// address it stands for, so that replies match the IPv4 endpoint they were
// sent to. Other addresses are returned unchanged.
func Unsynthesize(a netip.Addr) netip.Addr {
	p := Current()
	if !p.IsValid() || !a.Is6() || !p.Contains(a) {
		return a
	}
	if v4, ok := extract(p, a); ok {
		return v4
	}
	return a
}

// UnsynthesizeAddrPort is Unsynthesize for an address and port.
func UnsynthesizeAddrPort(ap netip.AddrPort) netip.AddrPort {
	if !Current().IsValid() {
		return ap
	}
	return netip.AddrPortFrom(Unsynthesize(ap.Addr()), ap.Port())
}

// embed and extract implement RFC 6052 section 2.2: the IPv4 address follows
// the prefix, skipping bits 64-71 (the "u" octet), which must be zero.
func embed(p netip.Prefix, v4 netip.Addr) netip.Addr {
	out := p.Addr().As16()
	src := v4.As4()
	pos := p.Bits() / 8
	for _, b := range src {
		if pos == 8 {
			out[pos] = 0
			pos++
		}
		out[pos] = b
		pos++
	}
	return netip.AddrFrom16(out)
}

func extract(p netip.Prefix, a netip.Addr) (netip.Addr, bool) {
	bits := p.Bits()
	if bits%8 != 0 || bits < 32 || bits > 96 || bits == 72 || bits == 80 || bits == 88 {
		return netip.Addr{}, false
	}
	b := a.As16()
	if bits < 96 && b[8] != 0 {
		return netip.Addr{}, false
	}
	var v4 [4]byte
	pos := bits / 8
	for i := range v4 {
		if pos == 8 {
			pos++
		}
		v4[i] = b[pos]
		pos++
	}
	return netip.AddrFrom4(v4), true
}

// translatable reports whether NAT64 can reach v4: global unicast and not in
// a range that only makes sense locally.
func translatable(v4 netip.Addr) bool {
	if !v4.IsGlobalUnicast() || v4.IsPrivate() {
		return false
	}
	// 100.64.0.0/10 (CGNAT), 192.0.0.0/24 (IETF protocol assignments).
	b := v4.As4()
	if b[0] == 100 && b[1]&0xc0 == 64 {
		return false
	}
	if b[0] == 192 && b[1] == 0 && b[2] == 0 {
		return false
	}
	return true
}
