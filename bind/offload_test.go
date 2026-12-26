package bind

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	wgConn "golang.zx2c4.com/wireguard/conn"
)

// Packets of any mix of sizes must arrive one by one, unchanged and from the right
// address, however the kernel joins them on the way.
func TestBatchesArriveAsPackets(t *testing.T) {
	newBind := func() (*SharedBind, []wgConn.ReceiveFunc) {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{})
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadBuffer(1 << 20)
		b, err := New(conn)
		if err != nil {
			t.Fatal(err)
		}
		fns, _, err := b.Open(0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { b.Close() })
		return b, fns
	}
	from, _ := newBind()
	to, fns := newBind()

	var sizes []int
	add := func(n, size int) {
		for range n {
			sizes = append(sizes, size)
		}
	}
	add(70, 1312) // more than fit in one message
	add(3, 96)
	add(1, 1312)
	add(2, 32)
	add(40, 148)
	add(1, 40)

	payload := func(i, size int) []byte {
		p := make([]byte, size, 1<<16-1) // WireGuard's buffers have this capacity
		for j := range p {
			p[j] = byte(i)
		}
		binary.BigEndian.PutUint32(p, uint32(i)|4<<24)
		return p
	}

	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			if host == "::1" {
				if c, err := net.Dial("udp", "[::1]:9"); err != nil {
					t.Skip("no IPv6")
				} else {
					c.Close()
				}
			}
			var bufs [][]byte
			for i, size := range sizes {
				bufs = append(bufs, payload(i, size))
			}
			ep := &wgConn.StdNetEndpoint{AddrPort: netip.AddrPortFrom(netip.MustParseAddr(host), to.GetPort())}
			if err := from.Send(bufs, ep); err != nil {
				t.Fatal(err)
			}

			batch := to.BatchSize()
			got, gotSizes, eps := make([][]byte, batch), make([]int, batch), make([]wgConn.Endpoint, batch)
			for i := range got {
				got[i] = make([]byte, 1<<16-1)
			}
			timeout := time.AfterFunc(5*time.Second, func() { to.Close() })
			defer timeout.Stop()
			for next := 0; next < len(sizes); {
				n, err := fns[0](got, gotSizes, eps)
				if err != nil {
					t.Fatalf("after %d packets: %v", next, err)
				}
				for i := range n {
					if want := payload(next, sizes[next]); string(got[i][:gotSizes[i]]) != string(want) {
						t.Fatalf("packet %d: got %d bytes, want %d, or its content differs", next, gotSizes[i], len(want))
					}
					if want := netip.AddrPortFrom(netip.MustParseAddr(host), from.GetPort()); eps[i].DstToString() != want.String() {
						t.Fatalf("packet %d is from %s, want %s", next, eps[i].DstToString(), want)
					}
					next++
				}
			}
		})
	}
}
