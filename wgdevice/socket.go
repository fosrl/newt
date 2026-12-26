package wgdevice

import (
	"errors"
	"net"

	"github.com/fosrl/newt/logger"
)

// socketBufferSize is what wireguard-go asks for too. The usual few hundred
// kilobytes overflow whenever a fast connection sends a burst.
const socketBufferSize = 7 << 20

// ListenUDP opens the socket for the device.
func ListenUDP(port uint16) (*net.UDPConn, error) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: int(port)})
	if err != nil {
		return nil, err
	}
	// The system may give less without an error
	if err := errors.Join(conn.SetReadBuffer(socketBufferSize), conn.SetWriteBuffer(socketBufferSize)); err != nil {
		logger.Debug("Could not enlarge the buffers of the UDP socket: %v", err)
	}
	forceBuffers(conn)
	return conn, nil
}
