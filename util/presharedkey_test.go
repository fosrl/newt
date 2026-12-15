package util

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func TestPresharedKeyHex(t *testing.T) {
	got, err := PresharedKeyHex("")
	if err != nil {
		t.Fatalf("empty key: %v", err)
	}
	if got != strings.Repeat("0", 64) {
		t.Fatalf("empty key = %q, want the all-zero key", got)
	}

	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	got, err = PresharedKeyHex(" " + base64.StdEncoding.EncodeToString(raw) + "\n")
	if err != nil {
		t.Fatalf("valid key: %v", err)
	}
	want := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	if got != want {
		t.Fatalf("key = %q, want %q", got, want)
	}

	for _, bad := range []string{"not base64", base64.StdEncoding.EncodeToString(raw[:16])} {
		if _, err := PresharedKeyHex(bad); err == nil {
			t.Fatalf("PresharedKeyHex(%q) succeeded, want an error", bad)
		}
	}
}

func TestRedactSecrets(t *testing.T) {
	data := map[string]interface{}{
		"presharedKey": "top-secret",
		"publicKey":    "pub",
		"peers": []interface{}{
			map[string]interface{}{"publicKey": "peer", "presharedKey": "peer-secret"},
		},
	}

	got := fmt.Sprintf("%+v", RedactSecrets(data))
	for _, secret := range []string{"top-secret", "peer-secret"} {
		if strings.Contains(got, secret) {
			t.Fatalf("redacted output %q still contains %q", got, secret)
		}
	}
	for _, kept := range []string{"publicKey:pub", "publicKey:peer"} {
		if !strings.Contains(got, kept) {
			t.Fatalf("redacted output %q lost %q", got, kept)
		}
	}

	// The original must be left untouched: it is decoded again after being logged.
	if data["presharedKey"] != "top-secret" {
		t.Fatal("RedactSecrets changed its input")
	}
}
