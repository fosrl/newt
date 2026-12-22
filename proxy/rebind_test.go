package proxy

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/fosrl/newt/internal/telemetry"
	"github.com/fosrl/newt/netstack2"
)

// TestRebindPortWithLiveConnection verifies that a netstack TCP target can be
// removed and re-added on the same port while a proxied connection accepted on
// that port is still open. Previously the rebind failed with "port is in use".
func TestRebindPortWithLiveConnection(t *testing.T) {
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
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 1024)
				for {
					if _, err := c.Read(buf); err != nil {
						return
					}
				}
			}()
		}
	}()

	pm := NewProxyManager(tnet)
	const listenIP = "100.64.0.1"
	const port = 53406
	target := backend.Addr().String()

	if err := pm.AddTarget("tcp", listenIP, port, target); err != nil {
		t.Fatalf("AddTarget: %v", err)
	}
	if err := pm.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer pm.Stop()

	// Open a proxied connection so the stack holds an accepted connection
	// on the port, then keep it open across the rebind.
	conn, err := tnet.DialContextTCP(context.Background(), &net.TCPAddr{IP: net.ParseIP(listenIP), Port: port})
	if err != nil {
		t.Fatalf("dial proxied port: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hi")); err != nil {
		t.Fatalf("write: %v", err)
	}
	time.Sleep(100 * time.Millisecond)

	if err := pm.RemoveTarget("tcp", listenIP, port); err != nil {
		t.Fatalf("RemoveTarget: %v", err)
	}
	if err := pm.AddTarget("tcp", listenIP, port, target); err != nil {
		t.Fatalf("rebind same port with live connection: %v", err)
	}

	// A second listener on a port that is already served must be refused.
	if err := pm.AddTarget("tcp", listenIP, port+1, target); err != nil {
		t.Fatalf("AddTarget on free port: %v", err)
	}
	if err := pm.startTarget("tcp", listenIP, port, target); err == nil {
		t.Fatalf("expected duplicate listener on active port %d to be rejected", port)
	}
}
