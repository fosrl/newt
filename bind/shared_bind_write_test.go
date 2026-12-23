//go:build !js && !windows

package bind

import (
	"net"
	"testing"
	"time"

	wgConn "golang.zx2c4.com/wireguard/conn"
)

// parkWriter leaves a goroutine waiting for conn to become writable while it
// holds the descriptor's write lock, with no wakeup on the way. That is the
// state a send is in after EAGAIN when the writability event never arrives.
func parkWriter(t *testing.T, conn *net.UDPConn) {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	parked := make(chan struct{})
	go func() {
		calls := 0
		_ = raw.Write(func(uintptr) bool {
			// The first wait consumes the initial writability event of the
			// edge-triggered poller. The second one has nothing left to wake it.
			calls++
			if calls == 2 {
				close(parked)
			}
			return false
		})
	}()
	select {
	case <-parked:
	case <-time.After(time.Second):
		// The event was already consumed, so the first wait is the lasting one.
	}
	time.Sleep(20 * time.Millisecond) // let it enter the wait
}

// TestSharedBindWriteRecoversFromStalledWriter checks that one stalled send
// does not block every other sender on the shared socket forever.
func TestSharedBindWriteRecoversFromStalledWriter(t *testing.T) {
	dst, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	dstAddr := dst.LocalAddr().(*net.UDPAddr)

	request := append(append([]byte{}, MagicTestRequest...), make([]byte, MagicPacketDataLen)...)
	writers := map[string]func(*SharedBind){
		"WriteToUDP": func(b *SharedBind) { _, _ = b.WriteToUDP([]byte("x"), dstAddr) },
		"Send": func(b *SharedBind) {
			_ = b.Send([][]byte{[]byte("x")}, &wgConn.StdNetEndpoint{AddrPort: dstAddr.AddrPort()})
		},
		"magic response": func(b *SharedBind) { b.handleMagicPacket(request, dstAddr) },
	}

	for name, write := range writers {
		t.Run(name, func(t *testing.T) {
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			b, err := New(conn)
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			parkWriter(t, conn)

			done := make(chan struct{})
			go func() { write(b); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("write is still blocked behind the stalled writer")
			}

			// The socket itself is fine, so the next write must go through.
			if _, err := b.WriteToUDP([]byte("after"), dstAddr); err != nil {
				t.Fatalf("write after the stall: %v", err)
			}
		})
	}
}
