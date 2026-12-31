package tcprelay_test

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/fosrl/newt/internal/relaytest"
	"github.com/fosrl/newt/tcprelay"
)

var loopback = netip.MustParseAddr("127.0.0.1")

func TestPacketsBothWays(t *testing.T) {
	dialer, stop := relaytest.Start(t, func(path string, packet []byte, send func([]byte)) {
		send([]byte(path + ":" + string(packet)))
	})
	// The first address doesn't answer on this port
	conn, err := dialer.Dial(context.Background(), []netip.Addr{netip.MustParseAddr("127.0.0.2"), loopback}, tcprelay.PathRelay)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.Addr() != loopback {
		t.Errorf("connected to %v", conn.Addr())
	}
	got := make(chan string, 2)
	go func() { _ = conn.Run(func(p []byte) { got <- string(p) }) }()

	conn.SendPacket(make([]byte, 1501)) // dropped, must not break the framing
	conn.SendPacket([]byte("a"))
	conn.SendPacket([]byte("b"))
	for _, want := range []string{"/relay:a", "/relay:b"} {
		select {
		case p := <-got:
			if p != want {
				t.Errorf("got %q, want %q", p, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no answer")
		}
	}

	stop()
	select {
	case <-conn.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("not closed when the exit node went away")
	}
}

// An exit node without a TCP relay may accept the connection and say nothing.
func TestDialGivesUp(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dialer := tcprelay.Dialer{Port: uint16(ln.Addr().(*net.TCPAddr).Port)}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := dialer.Dial(ctx, []netip.Addr{loopback}, tcprelay.PathRelay); err == nil {
		t.Fatal("connected to something that isn't an exit node")
	}
}
