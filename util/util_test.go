package util

import (
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func TestFixKey(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	key := base64.StdEncoding.EncodeToString(raw)

	got, err := FixKey(" " + key + "\n")
	if err != nil {
		t.Fatalf("FixKey(valid key) returned error: %v", err)
	}
	if want := hex.EncodeToString(raw); got != want {
		t.Errorf("FixKey(valid key) = %q, want %q", got, want)
	}
}

// A key that isn't valid base64 must come back as an error, not end the
// process: keys can arrive from the server.
func TestFixKeyInvalidBase64(t *testing.T) {
	for _, key := range []string{"not-a-valid-key!", "abc"} {
		got, err := FixKey(key)
		if err == nil {
			t.Errorf("FixKey(%q) = %q, want an error", key, got)
		}
		if got != "" {
			t.Errorf("FixKey(%q) returned %q alongside the error, want \"\"", key, got)
		}
	}
}
