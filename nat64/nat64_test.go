package nat64

import (
	"net/netip"
	"testing"
)

// Examples from RFC 6052 section 2.4 (192.0.2.33 embedded at each length).
var rfcExamples = []struct {
	prefix string
	synth  string
}{
	{"2001:db8::/32", "2001:db8:c000:221::"},
	{"2001:db8:100::/40", "2001:db8:1c0:2:21::"},
	{"2001:db8:122::/48", "2001:db8:122:c000:2:2100::"},
	{"2001:db8:122:300::/56", "2001:db8:122:3c0:0:221::"},
	{"2001:db8:122:344::/64", "2001:db8:122:344:c0:2:2100:0"},
	{"2001:db8:122:344::/96", "2001:db8:122:344::192.0.2.33"},
	{"64:ff9b::/96", "64:ff9b::192.0.2.33"},
}

func TestEmbedExtractRFC6052(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.33")
	for _, ex := range rfcExamples {
		p := netip.MustParsePrefix(ex.prefix)
		want := netip.MustParseAddr(ex.synth)
		if got := embed(p, v4); got != want {
			t.Errorf("embed(%s) = %s, want %s", p, got, want)
		}
		if got, ok := extract(p, want); !ok || got != v4 {
			t.Errorf("extract(%s, %s) = %s %v, want %s", p, want, got, ok, v4)
		}
	}
}

func TestPrefixFromSynthesized(t *testing.T) {
	for _, ex := range rfcExamples {
		p := netip.MustParsePrefix(ex.prefix)
		synth := embed(p, WellKnownIPv4())
		got, ok := PrefixFromSynthesized(synth)
		if !ok || got != p {
			t.Errorf("PrefixFromSynthesized(%s) = %s %v, want %s", synth, got, ok, p)
		}
	}
	for _, s := range []string{"192.0.0.170", "::ffff:192.0.0.170", "2001:db8::1", "64:ff9b::1.2.3.4"} {
		if p, ok := PrefixFromSynthesized(netip.MustParseAddr(s)); ok {
			t.Errorf("PrefixFromSynthesized(%s) = %s, want none", s, p)
		}
	}
}

func TestSynthesizeRoundTrip(t *testing.T) {
	t.Cleanup(func() { Set(netip.Prefix{}) })

	public := netip.MustParseAddrPort("203.0.113.7:21820")
	if got := SynthesizeAddrPort(public); got != public {
		t.Fatalf("without a prefix, got %s, want %s unchanged", got, public)
	}

	Set(netip.MustParsePrefix("64:ff9b::/96"))
	synth := SynthesizeAddrPort(public)
	if want := netip.MustParseAddrPort("[64:ff9b::203.0.113.7]:21820"); synth != want {
		t.Fatalf("SynthesizeAddrPort = %s, want %s", synth, want)
	}
	if back := UnsynthesizeAddrPort(synth); back != public {
		t.Fatalf("UnsynthesizeAddrPort = %s, want %s", back, public)
	}
	// IPv4-mapped input is treated as the IPv4 address.
	if got, ok := Synthesize(netip.MustParseAddr("::ffff:203.0.113.7")); !ok || got != synth.Addr() {
		t.Fatalf("Synthesize(mapped) = %s %v", got, ok)
	}

	for _, s := range []string{"10.1.2.3", "192.168.1.1", "172.16.0.1", "100.90.128.1", "127.0.0.1", "169.254.1.1", "192.0.0.170", "2001:db8::1"} {
		if got, ok := Synthesize(netip.MustParseAddr(s)); ok {
			t.Errorf("Synthesize(%s) = %s, want no translation", s, got)
		}
	}
	other := netip.MustParseAddr("2001:db8::1")
	if got := Unsynthesize(other); got != other {
		t.Errorf("Unsynthesize(%s) = %s, want unchanged", other, got)
	}

	Set(netip.Prefix{})
	if got := UnsynthesizeAddrPort(synth); got != synth {
		t.Fatalf("after clearing, UnsynthesizeAddrPort = %s, want unchanged", got)
	}
}
