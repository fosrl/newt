package clients

import (
	"strings"
	"testing"

	"github.com/fosrl/newt/util"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func newTestService(t *testing.T) *WireGuardService {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	dev := device.NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)
	if err := dev.IpcSet("private_key=" + util.FixKey(key.String())); err != nil {
		t.Fatalf("set private key: %v", err)
	}
	return &WireGuardService{device: dev}
}

func newTestKey(t *testing.T) string {
	t.Helper()
	key, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key.String()
}

// devicePresharedKey returns the preshared key (hex) the device holds for a peer.
func devicePresharedKey(t *testing.T, s *WireGuardService, publicKey string) string {
	t.Helper()
	config, err := s.device.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet: %v", err)
	}
	psk, ok := parsePeerPresharedKeys(config)[util.FixKey(publicKey)]
	if !ok {
		t.Fatalf("peer %s not found on the device", publicKey)
	}
	return psk
}

func TestParsePeerPresharedKeys(t *testing.T) {
	noKey := strings.Repeat("0", 64)
	got := parsePeerPresharedKeys(strings.Join([]string{
		"private_key=aa",
		"listen_port=1",
		"public_key=p1",
		"preshared_key=k1",
		"allowed_ip=10.0.0.1/32",
		"public_key=p2",
		"allowed_ip=10.0.0.2/32",
	}, "\n"))
	if len(got) != 2 || got["p1"] != "k1" || got["p2"] != noKey {
		t.Fatalf("parsePeerPresharedKeys = %v", got)
	}
}

func TestAddPeerToDevicePresharedKey(t *testing.T) {
	s := newTestService(t)
	noKey := strings.Repeat("0", 64)
	pub, psk := newTestKey(t), newTestKey(t)

	peer := Peer{PublicKey: pub, AllowedIPs: []string{"100.90.128.2/32"}}
	if err := s.addPeerToDevice(peer); err != nil {
		t.Fatalf("add without preshared key: %v", err)
	}
	if got := devicePresharedKey(t, s, pub); got != noKey {
		t.Fatalf("preshared key = %q, want none", got)
	}

	peer.PresharedKey = psk
	if err := s.addPeerToDevice(peer); err != nil {
		t.Fatalf("add with preshared key: %v", err)
	}
	if got := devicePresharedKey(t, s, pub); got != util.FixKey(psk) {
		t.Fatalf("preshared key = %q, want %q", got, util.FixKey(psk))
	}

	// Re-adding without a key clears it.
	peer.PresharedKey = ""
	if err := s.addPeerToDevice(peer); err != nil {
		t.Fatalf("re-add without preshared key: %v", err)
	}
	if got := devicePresharedKey(t, s, pub); got != noKey {
		t.Fatalf("preshared key = %q, want it cleared", got)
	}

	peer.PresharedKey = "not-a-key"
	if err := s.addPeerToDevice(peer); err == nil {
		t.Fatal("add with an invalid preshared key succeeded, want an error")
	}
}

func TestSyncPeersUpdatesPresharedKey(t *testing.T) {
	s := newTestService(t)
	noKey := strings.Repeat("0", 64)
	pub, psk1, psk2 := newTestKey(t), newTestKey(t), newTestKey(t)
	peer := Peer{PublicKey: pub, AllowedIPs: []string{"100.90.128.2/32"}}

	for _, step := range []struct{ psk, want string }{
		{"", noKey},
		{psk1, util.FixKey(psk1)},
		{psk2, util.FixKey(psk2)},
		{"", noKey},
	} {
		peer.PresharedKey = step.psk
		if err := s.syncPeers([]Peer{peer}); err != nil {
			t.Fatalf("syncPeers: %v", err)
		}
		if got := devicePresharedKey(t, s, pub); got != step.want {
			t.Fatalf("after sync with key %q: preshared key = %q, want %q", step.psk, got, step.want)
		}
	}
}
