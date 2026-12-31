package newt

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// A server whose certificate comes from a private CA needs only
// --tls-client-ca, without a client certificate.
func TestInitTrustsClientCAWithoutClientCert(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"success":true,"data":{"newtId":"id","secret":"secret"}}`))
	}))
	defer server.Close()

	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(caFile, ca, 0o600); err != nil {
		t.Fatal(err)
	}

	n, err := Init(context.Background(), Config{
		Endpoint:        server.URL,
		ProvisioningKey: "key",
		ConfigFile:      filepath.Join(dir, "config.json"),
		TLSClientCAs:    []string{caFile},
		DisableSSH:      true,
	})
	if err != nil {
		t.Fatalf("Init with a private CA: %v", err)
	}
	if id := n.GetConfig().ID; id != "id" {
		t.Fatalf("provisioned ID = %q, want %q", id, "id")
	}
}
