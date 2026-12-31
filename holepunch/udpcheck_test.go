package holepunch

import (
	"bytes"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fosrl/newt/bind"
	"github.com/fosrl/newt/internal/relaytest"
	"github.com/fosrl/newt/tcprelay"
	wgConn "golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Shorter waits, for every test in the package.
func init() {
	udpCheckInterval = 50 * time.Millisecond
	tcpCheckInterval = 50 * time.Millisecond
	udpCheckMinInterval = 0
	udpReturnGrace = 50 * time.Millisecond
}

// fakeExitNode is a relay port that can be told to act as if UDP was blocked.
type fakeExitNode struct {
	ExitNode
	addr    netip.AddrPort
	blocked atomic.Bool
	punches atomic.Int64 // over UDP
}

func newFakeExitNode(t *testing.T) *fakeExitNode {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	key, _ := wgtypes.GeneratePrivateKey()
	f := &fakeExitNode{addr: conn.LocalAddr().(*net.UDPAddr).AddrPort()}
	f.ExitNode = ExitNode{Endpoint: "127.0.0.1", RelayPort: f.addr.Port(), PublicKey: key.PublicKey().String()}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			switch {
			case f.blocked.Load():
			case bytes.HasPrefix(buf[:n], []byte(bind.ReflectRequest)):
				reply := append(bytes.Clone(bind.ReflectResponse), requestID(t, buf[:n])...)
				_, _ = conn.WriteToUDP(append(reply, from.String()...), from)
			default:
				f.punches.Add(1)
			}
		}
	}()
	return f
}

func startTestManager(t *testing.T, node ExitNode, tcp bool, dialer tcprelay.Dialer) (*Manager, *bind.SharedBind, []wgConn.ReceiveFunc) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	b, err := bind.New(conn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	fns, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(b, "id", "olm", "pk", nil)
	m.SetToken("token")
	m.SetTCPRelay(tcp, dialer)
	if err := m.StartMultipleExitNodes([]ExitNode{node}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Stop)
	return m, b, fns
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal(what)
}

func TestFallsBackToTCPAndReturns(t *testing.T) {
	node := newFakeExitNode(t)
	node.blocked.Store(true)
	var tcpPunches atomic.Int64
	dialer, _ := relaytest.Start(t, func(path string, packet []byte, send func([]byte)) {
		if path != tcprelay.PathRelay {
			t.Errorf("connected to %s", path)
		}
		if packet[0] == 4 { // WireGuard data
			send(packet)
			return
		}
		tcpPunches.Add(1)
	})
	m, b, fns := startTestManager(t, node.ExitNode, true, dialer)

	eventually(t, "never used TCP", m.UDPBlocked)
	eventually(t, "no hole punch over TCP", func() bool { return tcpPunches.Load() > 0 })

	// WireGuard's packets go over TCP, and the answer looks like it came from
	// the relay port
	ep := &wgConn.StdNetEndpoint{AddrPort: node.addr}
	if err := b.Send([][]byte{{4, 1, 2, 3}}, ep); err != nil {
		t.Fatal(err)
	}
	received := make(chan string, 1)
	go func() {
		bufs, sizes, eps := [][]byte{make([]byte, 1500)}, make([]int, 1), make([]wgConn.Endpoint, 1)
		if n, err := fns[len(fns)-1](bufs, sizes, eps); err == nil && n == 1 && sizes[0] == 4 {
			received <- eps[0].DstToString()
		}
	}()
	select {
	case from := <-received:
		if from != node.addr.String() {
			t.Errorf("packet came from %s, want %s", from, node.addr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no answer over TCP")
	}

	node.blocked.Store(false)
	eventually(t, "never went back to UDP", func() bool { return !m.UDPBlocked() })
	eventually(t, "no hole punch over UDP after going back", func() bool { return node.punches.Load() > 0 })
}

// Stopping the manager must not leave the bind sending into a closed connection.
func TestStopClearsRelay(t *testing.T) {
	node := newFakeExitNode(t)
	node.blocked.Store(true)
	dialer, _ := relaytest.Start(t, func(string, []byte, func([]byte)) {})
	m, b, _ := startTestManager(t, node.ExitNode, true, dialer)
	eventually(t, "never used TCP", m.UDPBlocked)
	m.Stop()
	eventually(t, "still on TCP after Stop", func() bool { return !m.UDPBlocked() })
	node.blocked.Store(false)
	before := node.punches.Load()
	if _, err := b.WriteToUDP([]byte("x"), net.UDPAddrFromAddrPort(node.addr)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "packets don't go over UDP after Stop", func() bool { return node.punches.Load() > before })
}

func TestStaysOnUDP(t *testing.T) {
	for _, tc := range []struct {
		name         string
		blocked, tcp bool
	}{
		{"works", false, true},
		{"TCP relay turned off", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := newFakeExitNode(t)
			node.blocked.Store(tc.blocked)
			dialer, _ := relaytest.Start(t, func(string, []byte, func([]byte)) { t.Error("used TCP") })
			m, _, _ := startTestManager(t, node.ExitNode, tc.tcp, dialer)
			time.Sleep(2500 * time.Millisecond) // a check takes 1.8s to fail
			if m.UDPBlocked() {
				t.Error("UDP reported as blocked")
			}
		})
	}
}

// An exit node from before the TCP relay neither replies nor accepts it.
func TestOldExitNodeStaysOnUDP(t *testing.T) {
	node := newFakeExitNode(t)
	dialer, stop := relaytest.Start(t, func(string, []byte, func([]byte)) {})
	stop()
	node.blocked.Store(true) // counts as no reply
	m, b, _ := startTestManager(t, node.ExitNode, true, dialer)
	time.Sleep(2500 * time.Millisecond)
	if m.UDPBlocked() {
		t.Error("UDP reported as blocked")
	}
	node.blocked.Store(false)
	if _, err := b.WriteToUDP([]byte("x"), net.UDPAddrFromAddrPort(node.addr)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "packets no longer go over UDP", func() bool { return node.punches.Load() > 0 })
}
