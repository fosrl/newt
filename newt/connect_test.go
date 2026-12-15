package newt

import (
	"context"
	"testing"

	"github.com/fosrl/newt/internal/telemetry"
	"github.com/fosrl/newt/websocket"
)

// A registration whose publicKey isn't valid base64 must fail that
// registration rather than end the process, and must not be stored or bring
// up a tunnel.
func TestHandleConnectRejectsInvalidServerKey(t *testing.T) {
	if err := telemetry.EnsureInstruments(); err != nil {
		t.Fatalf("EnsureInstruments: %v", err)
	}

	n := &Newt{config: Config{DNS: "1.1.1.1", MTU: 1280}}
	n.handleConnect(context.Background(), websocket.WSMessage{
		Type: "newt/wg/connect",
		Data: map[string]interface{}{
			"publicKey": "not-a-valid-key!",
			"endpoint":  "127.0.0.1:51820",
			"serverIP":  "100.89.128.1",
			"tunnelIP":  "100.89.128.4",
		},
	})

	if n.wgData.PublicKey != "" {
		t.Errorf("wgData was stored from a rejected registration: publicKey = %q", n.wgData.PublicKey)
	}
	if n.dev != nil || n.tun != nil {
		t.Error("a WireGuard device or TUN was created for a rejected registration")
	}
}
