//go:build !js

package bind

import (
	"net"
	"net/netip"
	"testing"
	"time"

	wgConn "golang.zx2c4.com/wireguard/conn"
)

func listenLoopback(t *testing.T, network string) *net.UDPConn {
	t.Helper()
	ip := net.IPv4(127, 0, 0, 1)
	if network == "udp6" {
		ip = net.IPv6loopback
	}
	conn, err := net.ListenUDP(network, &net.UDPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func addrPort(conn *net.UDPConn) netip.AddrPort {
	return conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

type received struct {
	data string
	from netip.AddrPort
}

// openTwoSockets returns a bind with an IPv4 and an IPv6 socket, as on Windows, and
// what WireGuard gets from it. stopped is closed when all receive functions ended.
func openTwoSockets(t *testing.T) (b *SharedBind, packets chan received, stopped chan struct{}) {
	t.Helper()
	b, err := New(listenLoopback(t, "udp4"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	if b.SupportsIPv6() {
		t.Fatal("an IPv4-only bind claims to support IPv6")
	}
	if err := b.SetIPv6Conn(listenLoopback(t, "udp6")); err != nil {
		t.Fatal(err)
	}
	if !b.SupportsIPv6() {
		t.Fatal("no IPv6 support with an IPv6 socket")
	}
	fns, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	packets, stopped = make(chan received, 16), make(chan struct{})
	ended := make(chan struct{}, len(fns))
	for _, fn := range fns {
		go func() {
			defer func() { ended <- struct{}{} }()
			bufs, sizes, eps := [][]byte{make([]byte, 1500)}, make([]int, 1), make([]wgConn.Endpoint, 1)
			for {
				n, err := fn(bufs, sizes, eps)
				if err != nil {
					return
				}
				if n > 0 {
					packets <- received{string(bufs[0][:sizes[0]]), eps[0].(*wgConn.StdNetEndpoint).AddrPort}
				}
			}
		}()
	}
	go func() {
		for range fns {
			<-ended
		}
		close(stopped)
	}()
	return b, packets, stopped
}

func expectPacket(t *testing.T, packets chan received, want received) {
	t.Helper()
	select {
	case got := <-packets:
		if got != want {
			t.Fatalf("got %v, want %v", got, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("%q did not arrive", want.data)
	}
}

func readFrom(t *testing.T, conn *net.UDPConn) received {
	t.Helper()
	buf := make([]byte, 1500)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, from, err := conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatal(err)
	}
	return received{string(buf[:n]), netip.AddrPortFrom(from.Addr().Unmap(), from.Port())}
}

func TestEachFamilyUsesItsSocket(t *testing.T) {
	b, packets, _ := openTwoSockets(t)
	for network, own := range map[string]*net.UDPConn{"udp4": b.GetUDPConn(), "udp6": b.GetIPv6Conn()} {
		t.Run(network, func(t *testing.T) {
			peer := listenLoopback(t, network)

			if err := b.Send([][]byte{[]byte("wireguard")}, &wgConn.StdNetEndpoint{AddrPort: addrPort(peer)}); err != nil {
				t.Fatal(err)
			}
			if got, want := readFrom(t, peer), (received{"wireguard", addrPort(own)}); got != want {
				t.Errorf("Send: got %v, want %v", got, want)
			}
			if _, err := b.WriteToUDP([]byte("punch"), peer.LocalAddr().(*net.UDPAddr)); err != nil {
				t.Fatal(err)
			}
			if got, want := readFrom(t, peer), (received{"punch", addrPort(own)}); got != want {
				t.Errorf("WriteToUDP: got %v, want %v", got, want)
			}

			if _, err := peer.WriteToUDPAddrPort([]byte("in"), addrPort(own)); err != nil {
				t.Fatal(err)
			}
			expectPacket(t, packets, received{"in", addrPort(peer)})

			// The answer to a test has to come from the socket the test went to
			if _, err := peer.WriteToUDPAddrPort([]byte(string(MagicTestRequest)+"12345678"), addrPort(own)); err != nil {
				t.Fatal(err)
			}
			if got, want := readFrom(t, peer), (received{string(MagicTestResponse) + "12345678", addrPort(own)}); got != want {
				t.Errorf("test answer: got %v, want %v", got, want)
			}
		})
	}
}

func TestIPv4MappedAddressUsesIPv4Socket(t *testing.T) {
	b, _, _ := openTwoSockets(t)
	peer := listenLoopback(t, "udp4")
	mapped := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To16(), Port: int(addrPort(peer).Port())}
	if _, err := b.WriteToUDP([]byte("mapped"), mapped); err != nil {
		t.Fatal(err)
	}
	if got, want := readFrom(t, peer), (received{"mapped", addrPort(b.GetUDPConn())}); got != want {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestRebindWithIPv6Socket(t *testing.T) {
	b, packets, stopped := openTwoSockets(t)
	peer4, peer6 := listenLoopback(t, "udp4"), listenLoopback(t, "udp6")
	rebind := func(withIPv6 bool) {
		t.Helper()
		if _, err := b.CloseSocket(); err != nil {
			t.Fatal(err)
		}
		if b.GetIPv6Conn() != nil {
			t.Fatal("CloseSocket left the IPv6 socket open")
		}
		if err := b.Rebind(listenLoopback(t, "udp4")); err != nil {
			t.Fatal(err)
		}
		if withIPv6 {
			if err := b.SetIPv6Conn(listenLoopback(t, "udp6")); err != nil {
				t.Fatal(err)
			}
		}
	}
	send := func(peer, to *net.UDPConn, data string) {
		t.Helper()
		if _, err := peer.WriteToUDPAddrPort([]byte(data), addrPort(to)); err != nil {
			t.Fatal(err)
		}
		expectPacket(t, packets, received{data, addrPort(peer)})
	}

	rebind(true)
	send(peer4, b.GetUDPConn(), "both, IPv4")
	send(peer6, b.GetIPv6Conn(), "both, IPv6")

	// IPv4 has to work when the IPv6 socket can't be opened again
	rebind(false)
	if b.SupportsIPv6() {
		t.Error("claims IPv6 support after losing the IPv6 socket")
	}
	send(peer4, b.GetUDPConn(), "only IPv4")

	rebind(true)
	send(peer6, b.GetIPv6Conn(), "IPv6 is back")

	// Closing must not hang on a receive function that waits for a socket
	if _, err := b.CloseSocket(); err != nil {
		t.Fatal(err)
	}
	b.Close()
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("receive functions still run after Close")
	}
}

func TestIPv6SocketAfterOpen(t *testing.T) {
	b, err := New(listenLoopback(t, "udp4"))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	if err := b.SetIPv6Conn(listenLoopback(t, "udp6")); err == nil {
		t.Error("accepted an IPv6 socket that nothing reads")
	}
}
