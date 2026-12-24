package holepunch

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/fosrl/newt/bind"
	wgConn "golang.zx2c4.com/wireguard/conn"
)

const publicIPv6 = "[2606:4700::9]:2000"

// startFakeGerbil answers reflection requests with answer, or not at all if it is empty.
func startFakeGerbil(t *testing.T, answer string) ExitNode {
	t.Helper()
	conn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("IPv6 loopback not available: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if answer == "" {
				continue
			}
			_, _ = conn.WriteToUDP(append([]byte("PANGOLIN_ADDR_RSP"), append(requestID(t, buf[:n]), answer...)...), addr)
		}
	}()
	// Newt punches the IPv4 address it resolved the name to
	return ExitNode{Endpoint: "127.0.0.1", Hostname: "::1", RelayPort: uint16(conn.LocalAddr().(*net.UDPAddr).Port)}
}

func requestID(t *testing.T, request []byte) []byte {
	var decoded struct {
		ID []byte `json:"id"`
	}
	if err := json.Unmarshal(request, &decoded); err != nil {
		t.Errorf("request %q: %v", request, err)
	}
	return decoded.ID
}

func TestPublicIPv6Endpoint(t *testing.T) {
	hostAddr := netip.MustParseAddr("2606:4700::1")
	for _, tc := range []struct {
		name   string
		answer string
		host   netip.Addr
		want   string // PORT stands for the socket's own port
	}{
		{"seen by exit node", publicIPv6, hostAddr, publicIPv6},
		{"behind NAT66", publicIPv6, netip.MustParseAddr("fd00::1"), publicIPv6},
		{"exit node without IPv6 in its container", "[fd00::5]:4000", hostAddr, "[2606:4700::1]:PORT"},
		{"exit node sees Docker's IPv4 gateway", "172.17.0.1:4000", hostAddr, "[2606:4700::1]:PORT"},
		{"old exit node", "", hostAddr, "[2606:4700::1]:PORT"},
		{"only a private address", "", netip.MustParseAddr("fd00::1"), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setHostIPv6(t, tc.host)
			m, port := newIPv6TestManager(t, "udp")
			m.AddExitNode(startFakeGerbil(t, tc.answer))
			got, ok := m.PublicIPv6Endpoint(context.Background())
			want := strings.Replace(tc.want, "PORT", port, 1)
			if ok != (want != "") || ok && got.String() != want {
				t.Fatalf("got %v, %v, want %q", got, ok, want)
			}
		})
	}
}

func TestPublicIPv6EndpointNeedsIPv6SocketAndHolePunching(t *testing.T) {
	setHostIPv6(t, netip.MustParseAddr("2606:4700::1"))
	m, _ := newIPv6TestManager(t, "udp4") // as on Windows
	if got, ok := m.PublicIPv6Endpoint(context.Background()); ok {
		t.Errorf("got %v with an IPv4-only socket", got)
	}
	m, _ = newIPv6TestManager(t, "udp")
	m.SetEnabled(false)
	if got, ok := m.PublicIPv6Endpoint(context.Background()); ok {
		t.Errorf("got %v with hole punching disabled", got)
	}
}

func setHostIPv6(t *testing.T, addr netip.Addr) {
	original := hostIPv6Source
	hostIPv6Source = func() (netip.Addr, bool) { return addr, true }
	t.Cleanup(func() { hostIPv6Source = original })
}

func newIPv6TestManager(t *testing.T, network string) (*Manager, string) {
	t.Helper()
	conn, err := net.ListenUDP(network, nil)
	if err != nil {
		t.Fatal(err)
	}
	sharedBind, err := bind.New(conn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sharedBind.Close() })
	recvFuncs, _, err := sharedBind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		bufs, sizes, eps := [][]byte{make([]byte, 1500)}, make([]int, 1), make([]wgConn.Endpoint, 1)
		for {
			if _, err := recvFuncs[0](bufs, sizes, eps); err != nil {
				return
			}
		}
	}()
	_, port, _ := net.SplitHostPort(conn.LocalAddr().String())
	return NewManager(sharedBind, "id", "newt", "key", nil), port
}

func TestReflectRequestFormat(t *testing.T) {
	// Gerbil's tests use this request too: both sides are updated separately
	want := `{"ephemeralPublicKey":"reflect","id":"MTIzNDU2Nzg=","pad":"00000000000000000000000000000000000"}`
	if got := string(reflectRequest([]byte("12345678"))); got != want {
		t.Errorf("request = %s (%d bytes)\nwant      %s (%d bytes)", got, len(got), want, len(want))
	}
}
