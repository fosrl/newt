package newt

import (
	"context"
	"testing"

	"github.com/fosrl/newt/internal/telemetry"
	"github.com/fosrl/newt/websocket"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// A registration whose publicKey isn't a valid WireGuard key must fail that
// registration rather than end the process, and must not be stored or bring
// up a tunnel.
func TestHandleConnectRejectsInvalidServerKey(t *testing.T) {
	if err := telemetry.EnsureInstruments(); err != nil {
		t.Fatalf("EnsureInstruments: %v", err)
	}

	for _, tc := range []struct{ name, key string }{
		{"not base64", "not-a-valid-key!"},
		{"base64 but not 32 bytes", "YWJj"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := &Newt{config: Config{DNS: "1.1.1.1", MTU: 1280}}
			n.handleConnect(context.Background(), websocket.WSMessage{
				Type: "newt/wg/connect",
				Data: map[string]interface{}{
					"publicKey": tc.key,
					"endpoint":  "127.0.0.1:51820",
					"serverIP":  "100.89.128.1",
					"tunnelIP":  "100.89.128.4",
				},
			})

			if n.wgData.PublicKey != "" || n.serverKey != (wgtypes.Key{}) {
				t.Errorf("a rejected registration was stored: publicKey = %q", n.wgData.PublicKey)
			}
			if n.dev != nil || n.tun != nil {
				t.Error("a WireGuard device or TUN was created for a rejected registration")
			}
		})
	}
}
