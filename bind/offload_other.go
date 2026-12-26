//go:build !linux

package bind

import (
	"net"
	"net/netip"

	"golang.org/x/net/ipv4"
)

const groMessages = 2

var gsoControlLen = 0

func enableOffload(*net.UDPConn) (tx, rx bool) { return false, false }

func sendOffloaded(conn *net.UDPConn, bufs [][]byte, addr netip.AddrPort) (bool, error) {
	return false, sendEach(conn, bufs, addr)
}

func splitCoalesced(_ []ipv4.Message, _, count int) int { return count }
