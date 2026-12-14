package util

import (
	"encoding/hex"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestFixKeyRoundTrip(t *testing.T) {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	h, err := FixKey(" " + k.String() + "\n")
	if err != nil {
		t.Fatalf("FixKey: %v", err)
	}
	if h != hex.EncodeToString(k[:]) {
		t.Fatalf("FixKey = %q, want %q", h, hex.EncodeToString(k[:]))
	}
	b, err := UnfixKey(h)
	if err != nil {
		t.Fatalf("UnfixKey: %v", err)
	}
	if b != k.String() {
		t.Fatalf("UnfixKey = %q, want %q", b, k.String())
	}
}

func TestFixKeyInvalid(t *testing.T) {
	for _, in := range []string{"", "not-a-valid-key!", "AAAA"} {
		if _, err := FixKey(in); err == nil {
			t.Errorf("FixKey(%q) returned no error", in)
		}
	}
}

func TestUnfixKeyInvalid(t *testing.T) {
	for _, in := range []string{"", "zz", "abcd"} {
		if _, err := UnfixKey(in); err == nil {
			t.Errorf("UnfixKey(%q) returned no error", in)
		}
	}
}
