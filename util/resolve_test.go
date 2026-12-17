package util

import (
	"net"
	"reflect"
	"testing"
)

func stubRoutes(t *testing.T, v4, v6 bool) {
	t.Helper()
	orig := hasRoute
	hasRoute = func(ip net.IP) bool {
		if ip.To4() != nil {
			return v4
		}
		return v6
	}
	t.Cleanup(func() { hasRoute = orig })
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
