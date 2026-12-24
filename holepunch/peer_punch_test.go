package holepunch

import (
	"net"
	"testing"
	"time"

	"github.com/fosrl/newt/bind"
)

func TestPeerPuncherSendsTestPacketsFromSharedSocket(t *testing.T) {
	listen := func() *net.UDPConn {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	local, peer := listen(), listen()
	sharedBind, err := bind.New(local)
	if err != nil {
		t.Fatal(err)
	}

	p := NewPeerPuncher(sharedBind)
	p.duration, p.interval = 100*time.Millisecond, 20*time.Millisecond

	// The second call finds the endpoint already being punched.
	for i := 0; i < 2; i++ {
		if err := p.Punch(peer.LocalAddr().String()); err != nil {
			t.Fatal(err)
		}
	}

	received := 0
	buf := make([]byte, 100)
	for {
		_ = peer.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, from, err := peer.ReadFromUDP(buf)
		if err != nil {
			break
		}
		if !bind.IsMagicPacket(buf[:n]) {
			t.Fatalf("got a packet that isn't a test packet: %q", buf[:n])
		}
		if from.String() != local.LocalAddr().String() {
			t.Fatalf("packet came from %s, want the shared socket %s", from, local.LocalAddr())
		}
		received++
	}
	if received < 2 || received > 6 {
		t.Fatalf("received %d packets, want one burst of about 5", received)
	}
}

func TestPeerPuncherRejectsInvalidEndpoint(t *testing.T) {
	p := NewPeerPuncher(nil)
	for _, endpoint := range []string{"", "example.com:51820", "192.0.2.1"} {
		if err := p.Punch(endpoint); err == nil {
			t.Errorf("Punch(%q) succeeded, want an error", endpoint)
		}
	}
}
