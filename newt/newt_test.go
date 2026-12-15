package newt

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fosrl/newt/healthcheck"
)

func TestWatchBlueprintFile_WriteTriggersSend(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "blueprint-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var calls atomic.Int32
	go watchBlueprintFile(ctx, f.Name(), func() error {
		calls.Add(1)
		return nil
	})

	time.Sleep(50 * time.Millisecond)

	if err := os.WriteFile(f.Name(), []byte("content"), 0644); err != nil {
		t.Fatal(err)
	}

	time.Sleep(700 * time.Millisecond)

	if calls.Load() != 1 {
		t.Errorf("expected 1 send call, got %d", calls.Load())
	}
}

func TestWatchBlueprintFile_DebounceCoalescesEvents(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "blueprint-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var calls atomic.Int32
	go watchBlueprintFile(ctx, f.Name(), func() error {
		calls.Add(1)
		return nil
	})

	time.Sleep(50 * time.Millisecond)

	for i := 0; i < 5; i++ {
		if err := os.WriteFile(f.Name(), []byte("change"), 0644); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}

	time.Sleep(700 * time.Millisecond)

	if calls.Load() != 1 {
		t.Errorf("expected 1 send call after debounce, got %d", calls.Load())
	}
}

func TestWatchBlueprintFile_ContextCancellationStops(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "blueprint-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()

	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		watchBlueprintFile(ctx, f.Name(), func() error { return nil })
		close(done)
	}()

	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Error("watchBlueprintFile did not exit after context cancellation")
	}
}

func TestWatchBlueprintFile_AtomicWriteTriggersSend(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "blueprint.yaml")
	if err := os.WriteFile(target, []byte("initial"), 0644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var calls atomic.Int32
	go watchBlueprintFile(ctx, target, func() error {
		calls.Add(1)
		return nil
	})

	time.Sleep(50 * time.Millisecond)

	tmp := filepath.Join(dir, "blueprint.yaml.tmp")
	if err := os.WriteFile(tmp, []byte("updated"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, target); err != nil {
		t.Fatal(err)
	}

	time.Sleep(700 * time.Millisecond)

	if calls.Load() < 1 {
		t.Errorf("expected at least 1 send call after atomic write, got %d", calls.Load())
	}
}

func TestWatchBlueprintFile_MissingFileReturnsGracefully(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		watchBlueprintFile(ctx, "/nonexistent/path/blueprint.yaml", func() error { return nil })
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Error("watchBlueprintFile did not return for missing file")
	}
}

func TestParseTargetString(t *testing.T) {
	tests := []struct {
		name           string
		input          string
		wantListenPort int
		wantTargetAddr string
		wantErr        bool
	}{
		{
			name:           "valid IPv4 basic",
			input:          "3001:192.168.1.1:80",
			wantListenPort: 3001,
			wantTargetAddr: "192.168.1.1:80",
			wantErr:        false,
		},
		{
			name:           "valid IPv4 localhost",
			input:          "8080:127.0.0.1:3000",
			wantListenPort: 8080,
			wantTargetAddr: "127.0.0.1:3000",
			wantErr:        false,
		},
		{
			name:           "valid IPv4 same ports",
			input:          "443:10.0.0.1:443",
			wantListenPort: 443,
			wantTargetAddr: "10.0.0.1:443",
			wantErr:        false,
		},
		{
			name:           "valid IPv6 loopback",
			input:          "3001:[::1]:8080",
			wantListenPort: 3001,
			wantTargetAddr: "[::1]:8080",
			wantErr:        false,
		},
		{
			name:           "valid IPv6 full address",
			input:          "80:[fd70:1452:b736:4dd5:caca:7db9:c588:f5b3]:8080",
			wantListenPort: 80,
			wantTargetAddr: "[fd70:1452:b736:4dd5:caca:7db9:c588:f5b3]:8080",
			wantErr:        false,
		},
		{
			name:           "valid IPv6 link-local",
			input:          "443:[fe80::1]:443",
			wantListenPort: 443,
			wantTargetAddr: "[fe80::1]:443",
			wantErr:        false,
		},
		{
			name:           "valid IPv6 all zeros compressed",
			input:          "8000:[::]:9000",
			wantListenPort: 8000,
			wantTargetAddr: "[::]:9000",
			wantErr:        false,
		},
		{
			name:           "valid IPv6 mixed notation",
			input:          "5000:[::ffff:192.168.1.1]:6000",
			wantListenPort: 5000,
			wantTargetAddr: "[::ffff:192.168.1.1]:6000",
			wantErr:        false,
		},
		{
			name:           "valid hostname",
			input:          "8080:example.com:80",
			wantListenPort: 8080,
			wantTargetAddr: "example.com:80",
			wantErr:        false,
		},
		{
			name:           "valid hostname with subdomain",
			input:          "443:api.example.com:8443",
			wantListenPort: 443,
			wantTargetAddr: "api.example.com:8443",
			wantErr:        false,
		},
		{
			name:           "valid localhost hostname",
			input:          "3000:localhost:3000",
			wantListenPort: 3000,
			wantTargetAddr: "localhost:3000",
			wantErr:        false,
		},
		{
			name:    "invalid - no colons",
			input:   "invalid",
			wantErr: true,
		},
		{
			name:    "invalid - empty string",
			input:   "",
			wantErr: true,
		},
		{
			name:    "invalid - non-numeric listen port",
			input:   "abc:192.168.1.1:80",
			wantErr: true,
		},
		{
			name:    "invalid - missing target port",
			input:   "3001:192.168.1.1",
			wantErr: true,
		},
		{
			name:    "invalid - IPv6 without brackets",
			input:   "3001:fd70:1452:b736:4dd5:caca:7db9:c588:f5b3:80",
			wantErr: true,
		},
		{
			name:    "invalid - only listen port",
			input:   "3001:",
			wantErr: true,
		},
		{
			name:    "invalid - missing host",
			input:   "3001::80",
			wantErr: true,
		},
		{
			name:    "invalid - IPv6 unclosed bracket",
			input:   "3001:[::1:80",
			wantErr: true,
		},
		{
			name:    "invalid - listen port zero",
			input:   "0:192.168.1.1:80",
			wantErr: true,
		},
		{
			name:    "invalid - listen port negative",
			input:   "-1:192.168.1.1:80",
			wantErr: true,
		},
		{
			name:    "invalid - listen port out of range",
			input:   "70000:192.168.1.1:80",
			wantErr: true,
		},
		{
			name:    "invalid - empty target port",
			input:   "3001:192.168.1.1:",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			listenPort, targetAddr, err := parseTargetString(tt.input)

			if (err != nil) != tt.wantErr {
				t.Errorf("parseTargetString(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
				return
			}

			if tt.wantErr {
				return
			}

			if listenPort != tt.wantListenPort {
				t.Errorf("parseTargetString(%q) listenPort = %d, want %d", tt.input, listenPort, tt.wantListenPort)
			}

			if targetAddr != tt.wantTargetAddr {
				t.Errorf("parseTargetString(%q) targetAddr = %q, want %q", tt.input, targetAddr, tt.wantTargetAddr)
			}
		})
	}
}

func TestParseTargetStringNetDialCompatibility(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"IPv4", "8080:127.0.0.1:80"},
		{"IPv6 loopback", "8080:[::1]:80"},
		{"IPv6 full", "8080:[2001:db8::1]:80"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, targetAddr, err := parseTargetString(tt.input)
			if err != nil {
				t.Fatalf("parseTargetString(%q) unexpected error: %v", tt.input, err)
			}

			_, _, err = net.SplitHostPort(targetAddr)
			if err != nil {
				t.Errorf("parseTargetString(%q) produced invalid net.Dial format %q: %v", tt.input, targetAddr, err)
			}
		})
	}
}

// TestPingNilNetstackReturnsError is the regression guard for fosrl/newt#439:
// a still-running ping goroutine calling ping() with a nil *netstack2.Net
// (after closeWgTunnel clears it during teardown/reconnect) must return an
// error instead of panicking with a nil pointer dereference.
func TestPingNilNetstackReturnsError(t *testing.T) {
	_, err := ping(nil, "127.0.0.1", 100*time.Millisecond)
	if err == nil {
		t.Fatal("expected error when tnet is nil, got nil")
	}
}

func TestApplyWgDataReplacesPreviousPayload(t *testing.T) {
	n := &Newt{wgData: WgData{
		HealthCheckTargets: []healthcheck.Config{
			{ID: 2, Status: 401, Path: "/api/mcp"},
			{ID: 1, Status: 200, Path: "/manifest.json"},
		},
	}}

	payload := []byte(`{
		"publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"healthCheckTargets": [
			{"id": 1, "hcPath": "/manifest.json", "hcStatus": null},
			{"id": 2, "hcPath": "/api/mcp", "hcStatus": 401}
		]
	}`)

	if err := n.applyWgData(payload); err != nil {
		t.Fatalf("applyWgData returned error: %v", err)
	}

	got := n.wgData.HealthCheckTargets
	if len(got) != 2 {
		t.Fatalf("expected 2 health check targets, got %d", len(got))
	}
	if got[0].ID != 1 || got[0].Status != 0 {
		t.Errorf("target 1 = {ID: %d, Status: %d}, want {ID: 1, Status: 0}", got[0].ID, got[0].Status)
	}
	if got[1].ID != 2 || got[1].Status != 401 {
		t.Errorf("target 2 = {ID: %d, Status: %d}, want {ID: 2, Status: 401}", got[1].ID, got[1].Status)
	}
}

func TestApplyWgDataClearsStaleFields(t *testing.T) {
	n := &Newt{wgData: WgData{
		TunnelIP:              "10.0.0.2",
		RemoteExitNodeSubnets: []string{"10.1.0.0/24"},
		HealthCheckTargets:    []healthcheck.Config{{ID: 1, Status: 200}},
	}}

	if err := n.applyWgData([]byte(`{"publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "tunnelIP": "10.0.0.3"}`)); err != nil {
		t.Fatalf("applyWgData returned error: %v", err)
	}

	if n.wgData.TunnelIP != "10.0.0.3" {
		t.Errorf("TunnelIP = %q, want %q", n.wgData.TunnelIP, "10.0.0.3")
	}
	if len(n.wgData.RemoteExitNodeSubnets) != 0 {
		t.Errorf("RemoteExitNodeSubnets = %v, want empty", n.wgData.RemoteExitNodeSubnets)
	}
	if len(n.wgData.HealthCheckTargets) != 0 {
		t.Errorf("HealthCheckTargets = %v, want empty", n.wgData.HealthCheckTargets)
	}
}

func TestApplyWgDataKeepsExistingDataOnDecodeError(t *testing.T) {
	n := &Newt{wgData: WgData{TunnelIP: "10.0.0.2"}}

	if err := n.applyWgData([]byte(`{"tunnelIP":`)); err == nil {
		t.Fatal("expected error for malformed payload, got nil")
	}

	if n.wgData.TunnelIP != "10.0.0.2" {
		t.Errorf("TunnelIP = %q, want %q", n.wgData.TunnelIP, "10.0.0.2")
	}
}

// TestShouldFireRecovery is the regression guard for the broken trigger gate
// that prevented data-plane recovery from ever firing under default settings
// (fosrl/newt#284, #310, pangolin#1004).
func TestShouldFireRecovery(t *testing.T) {
	const threshold = 4
	cases := []struct {
		name           string
		failures       int
		connectionLost bool
		want           bool
	}{
		{"below threshold, fresh", 3, false, false},
		{"below threshold, already lost", 3, true, false},
		{"at threshold, fresh — recovery must fire", threshold, false, true},
		{"at threshold, already lost — gate prevents re-fire", threshold, true, false},
		{"far above threshold, fresh", 100, false, true},
		{"far above threshold, already lost", 100, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := shouldFireRecovery(c.failures, threshold, c.connectionLost); got != c.want {
				t.Errorf("shouldFireRecovery(failures=%d, threshold=%d, lost=%v) = %v, want %v",
					c.failures, threshold, c.connectionLost, got, c.want)
			}
		})
	}
}
