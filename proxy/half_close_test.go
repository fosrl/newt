package proxy

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/fosrl/newt/internal/telemetry"
	"github.com/fosrl/newt/netstack2"
)

// TestTCPReplyAfterClientHalfClose verifies that a client that closes its
// sending side after the request (as "nc -N" does) still gets the reply.
func TestTCPReplyAfterClientHalfClose(t *testing.T) {
	if _, err := telemetry.Init(context.Background(), telemetry.Config{ServiceName: "test"}); err != nil {
		t.Fatalf("telemetry.Init: %v", err)
	}

	_, tnet, err := netstack2.CreateNetTUNWithOptions(
		[]netip.Addr{netip.MustParseAddr("100.64.0.1")},
		[]netip.Addr{},
		1420,
		netstack2.NetTunOptions{},
	)
	if err != nil {
		t.Fatalf("CreateNetTUNWithOptions: %v", err)
	}

	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("backend listen: %v", err)
	}
	defer backend.Close()
	go func() {
		c, err := backend.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		// Answer only once the whole request, up to the client's FIN, is in.
		if req, err := io.ReadAll(c); err == nil {
			_, _ = c.Write(append([]byte("reply to "), req...))
		}
	}()

	pm := NewProxyManager(tnet)
	const listenIP = "100.64.0.1"
	const port = 53408

	if err := pm.AddTarget("tcp", listenIP, port, backend.Addr().String()); err != nil {
		t.Fatalf("AddTarget: %v", err)
	}
	if err := pm.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer pm.Stop()

	conn, err := tnet.DialContextTCP(context.Background(), &net.TCPAddr{IP: net.ParseIP(listenIP), Port: port})
	if err != nil {
		t.Fatalf("dial proxied port: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	if _, err := conn.Write([]byte("request")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}

	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if want := "reply to request"; string(got) != want {
		t.Fatalf("reply = %q, want %q", got, want)
	}
}
