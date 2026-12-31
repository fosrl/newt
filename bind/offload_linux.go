//go:build linux

package bind

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// UDP segmentation offload: the kernel takes and returns many packets of one flow
// in one system call. The approach is wireguard-go's (conn/bind_std.go), whose bind
// opens its own sockets and so can't be used on a shared one.

const (
	// maxGSOSegments is the kernel's limit (UDP_MAX_SEGMENTS)
	maxGSOSegments = 64
	// maxGSOSize fits in a UDP packet over IPv4 and IPv6
	maxGSOSize = 1<<16 - 1 - 20 - 8
	// groMessages is how many coalesced messages are read at a time. Each can
	// hold maxGSOSegments packets.
	groMessages = 2
)

var gsoControlLen = unix.CmsgSpace(2)

// enableOffload turns on what the kernel supports.
func enableOffload(conn *net.UDPConn) (tx, rx bool) {
	rc, err := conn.SyscallConn()
	if err != nil {
		return false, false
	}
	_ = rc.Control(func(fd uintptr) {
		_, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_SEGMENT)
		tx = err == nil
		// Kernels before 5.12 can't return UDP_GRO, and have bugs in it
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 1)
		on, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO)
		rx = err == nil && on == 1
		if !rx {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 0)
		}
	})
	return tx, rx
}

// sendOffloaded sends bufs, in order, with as few system calls as it can. It
// reports whether offload still works. bufs are overwritten.
func sendOffloaded(conn *net.UDPConn, bufs [][]byte, addr netip.AddrPort) (bool, error) {
	for len(bufs) > 0 {
		// Packets of one size, the last of which can be shorter
		size, n, total := len(bufs[0]), 1, len(bufs[0])
		for n < len(bufs) && n < maxGSOSegments && len(bufs[n]) <= size &&
			total+len(bufs[n]) <= min(maxGSOSize, cap(bufs[0])) {
			total += len(bufs[n])
			n++
			if len(bufs[n-1]) < size {
				break
			}
		}
		if n > 1 {
			joined := bufs[0]
			for _, buf := range bufs[1:n] {
				joined = append(joined, buf...)
			}
			var control [32]byte
			if _, _, err := conn.WriteMsgUDPAddrPort(joined, gsoControl(control[:], uint16(size)), addr); err != nil {
				// EIO: the network card can't do it. Other errors, such as the
				// packets not fitting the MTU, can be this destination's.
				works := !errors.Is(err, unix.EIO)
				return works, sendEach(conn, bufs, addr)
			}
		} else if _, err := conn.WriteToUDPAddrPort(bufs[0], addr); err != nil {
			return true, err
		}
		bufs = bufs[n:]
	}
	return true, nil
}

// gsoControl writes the control message that makes the kernel cut a packet into
// segments of size to buf.
func gsoControl(buf []byte, size uint16) []byte {
	buf = buf[:gsoControlLen]
	binary.NativeEndian.PutUint32(buf[len(buf)-4:], 0)
	if unix.SizeofPtr == 8 {
		binary.NativeEndian.PutUint64(buf, uint64(unix.CmsgLen(2)))
	} else {
		binary.NativeEndian.PutUint32(buf, uint32(unix.CmsgLen(2)))
	}
	binary.NativeEndian.PutUint32(buf[unix.SizeofPtr:], unix.SOL_UDP)
	binary.NativeEndian.PutUint32(buf[unix.SizeofPtr+4:], unix.UDP_SEGMENT)
	binary.NativeEndian.PutUint16(buf[unix.CmsgLen(0):], size)
	return buf
}

// groSize returns the size of the packets that were joined, or 0.
func groSize(control []byte) int {
	for len(control) > unix.SizeofCmsghdr {
		hdr, data, rest, err := unix.ParseOneSocketControlMessage(control)
		if err != nil {
			return 0
		}
		if hdr.Level == unix.SOL_UDP && hdr.Type == unix.UDP_GRO && len(data) >= 2 {
			return int(binary.NativeEndian.Uint16(data))
		}
		control = rest
	}
	return 0
}

// splitCoalesced cuts the messages read into msgs[first:] into packets and moves
// those to the front. It returns how many there are.
func splitCoalesced(msgs []ipv4.Message, first, count int) int {
	n := 0
	for i := first; i < first+count; i++ {
		msg := &msgs[i]
		data, addr := msg.Buffers[0][:msg.N], msg.Addr
		size := groSize(msg.OOB[:msg.NN])
		if size == 0 {
			size = len(data)
		}
		// n <= i: a message must not be overwritten before it is split. WireGuard's
		// batches have room for every packet.
		for len(data) > 0 && n <= i {
			packet := data[:min(size, len(data))]
			data = data[len(packet):]
			msgs[n].N = copy(msgs[n].Buffers[0], packet)
			msgs[n].Addr = addr
			n++
		}
	}
	return n
}
