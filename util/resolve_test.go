package util

import (
	"net"
	"net/netip"
	"reflect"
	"testing"
)

// stubRoutes makes every IPv4 and IPv6 address routable or not. IPv4 routes
// come from v4Src (a CLAT address such as 192.0.0.4 makes them translated).
func stubRoutes(t *testing.T, v4, v6 bool) {
	t.Helper()
	stubRoutesFrom(t, v4, netip.MustParseAddr("198.51.100.10"), v6)
}

func stubRoutesFrom(t *testing.T, v4 bool, v4Src netip.Addr, v6 bool) {
	t.Helper()
	orig := probeRoute
	probeRoute = func(ip net.IP) (netip.Addr, bool) {
		if ip.To4() != nil {
			return v4Src, v4
		}
		return netip.MustParseAddr("2001:db8:ffff::10"), v6
	}
	t.Cleanup(func() { probeRoute = orig })
}

func stubDemoteTranslated(t *testing.T, demote bool) {
	t.Helper()
	orig := demoteTranslatedIPv4
	demoteTranslatedIPv4 = demote
	t.Cleanup(func() { demoteTranslatedIPv4 = orig })
}

func ipStrings(ips []net.IP) []string {
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip.String()
	}
	return out
}

func TestOrderCandidates(t *testing.T) {
	// DNS order as a resolver might return it: AAAA first, a duplicate, and
	// an IPv4 address in its 16-byte form.
	ips := []net.IP{
		net.ParseIP("2001:db8::1"),
		net.ParseIP("192.0.2.1"),
		net.ParseIP("2001:db8::2"),
		net.ParseIP("192.0.2.1").To16(),
		net.ParseIP("192.0.2.2"),
	}

	tests := []struct {
		name   string
		v4, v6 bool
		want   []string
	}{
		{"dual-stack prefers IPv4", true, true,
			[]string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"}},
		{"IPv4-only network", true, false,
			[]string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"}},
		{"IPv6-only network prefers IPv6", false, true,
			[]string{"2001:db8::1", "2001:db8::2", "192.0.2.1", "192.0.2.2"}},
		{"no routes keeps IPv4 first", false, false,
			[]string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stubRoutes(t, tt.v4, tt.v6)
			got := ipStrings(orderCandidates(ips))
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("orderCandidates = %v, want %v", got, tt.want)
			}
		})
	}
}

// An A-only endpoint on an IPv6-only network must still resolve to its IPv4
// address, which the shared bind reaches through NAT64.
func TestOrderCandidatesIPv4OnlyRecordOnIPv6Network(t *testing.T) {
	stubRoutes(t, false, true)
	got := ipStrings(orderCandidates([]net.IP{net.ParseIP("192.0.2.1")}))
	if want := []string{"192.0.2.1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("orderCandidates = %v, want %v", got, want)
	}
}

func TestResolveDomainLiteralIPv6(t *testing.T) {
	stubRoutes(t, true, false)
	for in, want := range map[string]string{
		"[2001:db8::1]:21820": "[2001:db8::1]:21820",
		"2001:db8::1":         "2001:db8::1",
		"192.0.2.1:51820":     "192.0.2.1:51820",
	} {
		got, err := ResolveDomain(in)
		if err != nil || got != want {
			t.Errorf("ResolveDomain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestHasRouteLoopback(t *testing.T) {
	if !HasRoute(net.ParseIP("127.0.0.1")) {
		t.Error("HasRoute(127.0.0.1) = false, want true")
	}
}

func TestWithDefaultPort(t *testing.T) {
	for in, want := range map[string]string{
		"exit.example.com":      "exit.example.com:21820",
		"exit.example.com:1234": "exit.example.com:1234",
		"192.0.2.1":             "192.0.2.1:21820",
		"192.0.2.1:1234":        "192.0.2.1:1234",
		"2001:db8::1":           "[2001:db8::1]:21820",
		"[2001:db8::1]":         "[2001:db8::1]:21820",
		"[2001:db8::1]:1234":    "[2001:db8::1]:1234",
	} {
		if got := WithDefaultPort(in, 21820); got != want {
			t.Errorf("WithDefaultPort(%q) = %q, want %q", in, got, want)
		}
	}
}

// On a carrier network with a CLAT (464XLAT), IPv4 is routable but goes
// through the carrier's translator; a native IPv6 address ranks above it.
func TestOrderCandidatesCLAT(t *testing.T) {
	ips := []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")}

	for _, src := range []string{"192.0.0.4", "192.0.0.2"} {
		t.Run(src, func(t *testing.T) {
			stubDemoteTranslated(t, true)
			stubRoutesFrom(t, true, netip.MustParseAddr(src), true)
			got := ipStrings(orderCandidates(ips))
			if want := []string{"2001:db8::1", "192.0.2.1"}; !reflect.DeepEqual(got, want) {
				t.Errorf("orderCandidates = %v, want %v", got, want)
			}
		})
	}

	// No AAAA record: the translated IPv4 address is still used.
	t.Run("A only", func(t *testing.T) {
		stubDemoteTranslated(t, true)
		stubRoutesFrom(t, true, netip.MustParseAddr("192.0.0.4"), true)
		got := ipStrings(orderCandidates([]net.IP{net.ParseIP("192.0.2.1")}))
		if want := []string{"192.0.2.1"}; !reflect.DeepEqual(got, want) {
			t.Errorf("orderCandidates = %v, want %v", got, want)
		}
	})

	// Windows olm can only send IPv4, so the CLAT is treated as native there.
	t.Run("not demoted", func(t *testing.T) {
		stubDemoteTranslated(t, false)
		stubRoutesFrom(t, true, netip.MustParseAddr("192.0.0.4"), true)
		got := ipStrings(orderCandidates(ips))
		if want := []string{"192.0.2.1", "2001:db8::1"}; !reflect.DeepEqual(got, want) {
			t.Errorf("orderCandidates = %v, want %v", got, want)
		}
	})

	// 192.0.0.8 is just outside 192.0.0.0/29.
	t.Run("outside the CLAT range", func(t *testing.T) {
		stubDemoteTranslated(t, true)
		stubRoutesFrom(t, true, netip.MustParseAddr("192.0.0.8"), true)
		got := ipStrings(orderCandidates(ips))
		if want := []string{"192.0.2.1", "2001:db8::1"}; !reflect.DeepEqual(got, want) {
			t.Errorf("orderCandidates = %v, want %v", got, want)
		}
	})
}

func TestRouteFamilies(t *testing.T) {
	stubRoutesFrom(t, true, netip.MustParseAddr("192.0.0.4"), true)
	if got, want := RouteFamilies(), (Families{IPv4: true, IPv4Translated: true, IPv6: true}); got != want {
		t.Errorf("RouteFamilies = %+v, want %+v", got, want)
	}
	stubRoutes(t, false, true)
	if got, want := RouteFamilies(), (Families{IPv6: true}); got != want {
		t.Errorf("RouteFamilies = %+v, want %+v", got, want)
	}
}

func TestResolveDomainIPv4FirstUpstreamLiteral(t *testing.T) {
	for in, want := range map[string]string{
		"[2001:db8::1]:21820": "[2001:db8::1]:21820",
		"192.0.2.1":           "192.0.2.1",
	} {
		got, err := ResolveDomainIPv4FirstUpstream(in, nil)
		if err != nil || got != want {
			t.Errorf("ResolveDomainIPv4FirstUpstream(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}
