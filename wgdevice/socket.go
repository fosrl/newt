package wgdevice

import (
	"errors"
	"net"

	"github.com/fosrl/newt/bind"
	"github.com/fosrl/newt/logger"
)

// socketBufferSize is what wireguard-go asks for too. The usual few hundred
// kilobytes overflow whenever a fast connection sends a burst.
const socketBufferSize = 7 << 20

// ListenUDP opens the socket for the device. It is IPv4-only if IPv6 needs one of its
// own, see bind.SeparateIPv6Socket.
func ListenUDP(port uint16) (*net.UDPConn, error) {
	network := "udp"
	if bind.SeparateIPv6Socket {
		network = "udp4"
	}
	conn, err := net.ListenUDP(network, &net.UDPAddr{IP: net.IPv4zero, Port: int(port)})
	if err != nil {
		return nil, err
	}
	enlargeBuffers(conn)
	return conn, nil
}

func enlargeBuffers(conn *net.UDPConn) {
	// The system may give less without an error
	if err := errors.Join(conn.SetReadBuffer(socketBufferSize), conn.SetWriteBuffer(socketBufferSize)); err != nil {
		logger.Debug("Could not enlarge the buffers of the UDP socket: %v", err)
	}
	forceBuffers(conn)
}

// NewBind opens the device's socket, or two where IPv6 needs its own.
func NewBind(port uint16) (*bind.SharedBind, error) {
	conn, err := ListenUDP(port)
	if err != nil {
		return nil, err
	}
	shared, err := bind.New(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	shared.AddIPv6Socket(enlargeBuffers)
	return shared, nil
}
