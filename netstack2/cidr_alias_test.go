package netstack2

import (
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func TestMapPrefixAddress(t *testing.T) {
	tests := []struct {
		name   string
		dst    string
		from   string
		to     string
		want   string
		wantOk bool
	}{
		{"maps host bits of a /24", "192.168.100.37", "192.168.100.0/24", "192.168.1.0/24", "192.168.1.37", true},
		{"maps the network address", "192.168.100.0", "192.168.100.0/24", "192.168.1.0/24", "192.168.1.0", true},
		{"maps the broadcast address", "192.168.100.255", "192.168.100.0/24", "192.168.1.0/24", "192.168.1.255", true},
		{"ignores host bits set in the prefixes", "192.168.100.37", "192.168.100.9/24", "192.168.1.1/24", "192.168.1.37", true},
		{"maps a prefix that is not byte aligned", "10.0.3.200", "10.0.0.0/22", "172.16.4.0/22", "172.16.7.200", true},
		{"maps a /16", "10.20.30.40", "10.20.0.0/16", "10.99.0.0/16", "10.99.30.40", true},
		{"maps IPv6", "fd00:1::abcd", "fd00:1::/64", "fd00:2::/64", "fd00:2::abcd", true},
		{"does not map different sizes", "192.168.100.37", "192.168.100.0/24", "192.168.1.0/25", "", false},
		{"does not map a single host", "10.0.0.1", "10.0.0.1/32", "10.0.0.2/32", "", false},
		{"does not map a host rewrite of a wider prefix", "192.168.100.37", "192.168.100.0/24", "192.168.1.1/32", "", false},
		{"does not map a destination outside the prefix", "192.168.200.37", "192.168.100.0/24", "192.168.1.0/24", "", false},
		{"does not map across families", "192.168.100.37", "192.168.100.0/24", "fd00::/120", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := mapPrefixAddress(
				netip.MustParseAddr(tt.dst),
				netip.MustParsePrefix(tt.from),
				netip.MustParsePrefix(tt.to),
			)
			if ok != tt.wantOk {
				t.Fatalf("ok = %v, want %v (got %s)", ok, tt.wantOk, got)
			}
			if !tt.wantOk {
				return
			}
			if want := netip.MustParseAddr(tt.want); got != want {
				t.Fatalf("got %s, want %s", got, want)
			}
		})
	}
}

// A CIDR alias rule (DestPrefix = alias range, RewriteTo = real range of the
// same size) must send each alias host to the matching real host, not
// collapse every packet onto the real range's base address.
func TestHandleIncomingPacket_CIDRAliasMapsHostForHost(t *testing.T) {
	ph, err := NewProxyHandler(ProxyHandlerOptions{EnableICMP: true, MTU: 1500})
	if err != nil {
		t.Fatalf("NewProxyHandler: %v", err)
	}
	if err := ph.Initialize(noopNotification{}); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer ph.Close()

	srcAddr := netip.MustParseAddr("100.90.128.4")

	ph.AddSubnetRule(SubnetRule{
		SourcePrefix: netip.MustParsePrefix("100.90.128.4/32"),
		DestPrefix:   netip.MustParsePrefix("192.168.100.0/24"),
		RewriteTo:    "192.168.1.0/24",
	})

	for _, host := range []string{"1", "37", "254"} {
		aliasAddr := netip.MustParseAddr("192.168.100." + host)
		realAddr := netip.MustParseAddr("192.168.1." + host)

		if !ph.HandleIncomingPacket(buildICMPEchoRequest(t, srcAddr, aliasAddr)) {
			t.Fatalf("expected packet to %s to be matched and injected", aliasAddr)
		}

		got, ok := ph.LookupDestinationRewrite(srcAddr.String(), aliasAddr.String(), 0, uint8(header.ICMPv4ProtocolNumber))
		if !ok {
			t.Fatalf("expected a destination rewrite for %s", aliasAddr)
		}
		if got != realAddr {
			t.Fatalf("alias %s rewrote to %s, want %s", aliasAddr, got, realAddr)
		}
	}
}

// Host aliases send RewriteTo as "<ip>/32" for a /32 DestPrefix. That must
// keep resolving to exactly that IP.
func TestResolveRewriteAddress_HostAliasUnchanged(t *testing.T) {
	ph := &ProxyHandler{}
	rule := &SubnetRule{
		DestPrefix: netip.MustParsePrefix("100.96.128.9/32"),
		RewriteTo:  "10.1.1.5/32",
	}

	got, err := ph.resolveRewriteAddress(rule, netip.MustParseAddr("100.96.128.9"))
	if err != nil {
		t.Fatalf("resolveRewriteAddress: %v", err)
	}
	if want := netip.MustParseAddr("10.1.1.5"); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}
