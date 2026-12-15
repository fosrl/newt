package newt

import (
	"context"
	"net/netip"
	"testing"

	"github.com/fosrl/newt/internal/telemetry"
	"github.com/fosrl/newt/netstack2"
	"github.com/fosrl/newt/websocket"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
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

	t.Run("established tunnel stays up", func(t *testing.T) {
		tun, _, err := netstack2.CreateNetTUN([]netip.Addr{netip.MustParseAddr("100.89.128.4")}, nil, 1280)
		if err != nil {
			t.Fatalf("CreateNetTUN: %v", err)
		}
		dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
		t.Cleanup(dev.Close)

		privateKey, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatalf("GeneratePrivateKey: %v", err)
		}
		serverKey := privateKey.PublicKey()
		stopped := false
		n := &Newt{
			config:                 Config{DNS: "1.1.1.1", MTU: 1280},
			connected:              true,
			dev:                    dev,
			tun:                    tun,
			wgData:                 WgData{PublicKey: serverKey.String(), ServerIP: "100.89.128.1"},
			serverKey:              serverKey,
			stopFunc:               func() { stopped = true },
			pendingRegisterChainId: "chain-1",
		}
		n.handleConnect(context.Background(), websocket.WSMessage{
			Type: "newt/wg/connect",
			Data: map[string]interface{}{
				"publicKey": "not-a-valid-key!",
				"endpoint":  "127.0.0.1:51820",
				"serverIP":  "100.89.128.2",
				"tunnelIP":  "100.89.128.5",
				"chainId":   "chain-1",
			},
		})

		if !n.connected || n.dev != dev || n.tun != tun {
			t.Error("a rejected registration tore down the established tunnel")
		}
		if n.wgData.ServerIP != "100.89.128.1" || n.serverKey != serverKey {
			t.Error("a rejected registration replaced the current tunnel data")
		}
		if stopped || n.pendingRegisterChainId != "chain-1" {
			t.Error("a rejected registration ended its register chain, so a valid retry in it would be dropped")
		}
	})
}

// applyWgData stores the server's key together with the rest of the data, and
// a payload with a bad key changes neither.
func TestApplyWgDataSetsServerKey(t *testing.T) {
	privateKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}
	serverKey := privateKey.PublicKey()

	n := &Newt{}
	if err := n.applyWgData([]byte(`{"publicKey": " ` + serverKey.String() + ` ", "tunnelIP": "10.0.0.2"}`)); err != nil {
		t.Fatalf("applyWgData returned error: %v", err)
	}
	if n.serverKey != serverKey || n.wgData.TunnelIP != "10.0.0.2" {
		t.Fatalf("serverKey = %v, TunnelIP = %q; want %v, %q", n.serverKey, n.wgData.TunnelIP, serverKey, "10.0.0.2")
	}

	if err := n.applyWgData([]byte(`{"publicKey": "not-a-valid-key!", "tunnelIP": "10.0.0.3"}`)); err == nil {
		t.Fatal("expected error for an invalid server key, got nil")
	}
	if n.serverKey != serverKey || n.wgData.TunnelIP != "10.0.0.2" {
		t.Errorf("a payload with a bad key changed the stored data: serverKey = %v, TunnelIP = %q", n.serverKey, n.wgData.TunnelIP)
	}
}
