// Package tcprelay sends packets to an exit node over TCP port 443, for networks
// that block UDP. A connection looks like HTTPS: TLS, an HTTP request that is
// upgraded, then frames. See docs/tcp-relay.md; the other end is in gerbil.
package tcprelay

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/fosrl/newt/nat64"
)

const (
	// serverName tells the exit node's SNI proxy to handle the connection
	// itself. Must match gerbil's relaySNI and Pangolin's GERBIL_RELAY_SNI.
	serverName = "relay.gerbil.invalid"
	upgrade    = "pangolin-relay"

	// PathRelay carries what is normally sent to the exit node's relay port.
	PathRelay = "/relay"
	// PathWireGuard carries what is normally sent to its WireGuard port.
	PathWireGuard = "/wireguard"

	defaultPort = 443
	maxPacket   = 1500
	// Together these hold about 50ms at 40 Mbit/s. More only adds delay.
	queueSize    = 128
	maxUnsent    = 64 * 1024
	dialTimeout  = 5 * time.Second
	writeTimeout = 15 * time.Second
	pingInterval = 20 * time.Second
	// readTimeout closes a connection that brought nothing for this long. The
	// exit node answers pings, so two went unanswered.
	readTimeout = 45 * time.Second
)

// Dialer opens connections to exit nodes. The zero value is ready to use.
type Dialer struct {
	// Control is set on every socket, see net.Dialer. olm uses it to keep the
	// connection out of its own tunnel.
	Control func(network, address string, c syscall.RawConn) error
	// Port replaces port 443, for tests.
	Port uint16
}

// Conn is a connection to an exit node.
type Conn struct {
	conn      net.Conn
	r         *bufio.Reader
	addr      netip.Addr
	queue     chan []byte // whole frames
	done      chan struct{}
	closeOnce sync.Once
}

// Dial connects to the first of addrs that works. Nothing is read until Run.
func (d Dialer) Dial(ctx context.Context, addrs []netip.Addr, path string) (*Conn, error) {
	err := errors.New("no addresses to connect to")
	for _, addr := range addrs {
		var c *Conn
		if c, err = d.dial(ctx, addr.Unmap(), path); err == nil {
			return c, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, err
}

func (d Dialer) dial(ctx context.Context, addr netip.Addr, path string) (*Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()

	dialer := tls.Dialer{
		NetDialer: &net.Dialer{Control: func(network, address string, c syscall.RawConn) error {
			limitUnsent(c, maxUnsent)
			if d.Control != nil {
				return d.Control(network, address, c)
			}
			return nil
		}},
		Config: &tls.Config{
			ServerName: serverName,
			// The certificate is self-signed. TLS is only here to pass
			// firewalls; the packets inside are encrypted and authenticated
			// against the exit node's key, the same as over UDP.
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
			NextProtos:         []string{"http/1.1"},
		},
	}
	port := d.Port
	if port == 0 {
		port = defaultPort
	}
	conn, err := dialer.DialContext(ctx, "tcp", nat64.SynthesizeAddrPort(netip.AddrPortFrom(addr, port)).String())
	if err != nil {
		return nil, err
	}
	// Covers the upgrade, which doesn't take a context
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	r, err := upgradeConn(conn, path)
	if !stop() && err == nil {
		err = context.Cause(ctx)
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	c := &Conn{
		conn:  conn,
		r:     r,
		addr:  addr,
		queue: make(chan []byte, queueSize),
		done:  make(chan struct{}),
	}
	go c.writeLoop()
	return c, nil
}

func upgradeConn(conn net.Conn, path string) (*bufio.Reader, error) {
	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", path, serverName, upgrade); err != nil {
		return nil, err
	}
	r := bufio.NewReaderSize(conn, 16*1024)
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Upgrade") != upgrade {
		return nil, fmt.Errorf("exit node has no TCP relay (HTTP status %d)", resp.StatusCode)
	}
	return r, nil
}

// Addr is the address of the exit node this is connected to.
func (c *Conn) Addr() netip.Addr { return c.addr }

// Done is closed when the connection is.
func (c *Conn) Done() <-chan struct{} { return c.done }

// Close closes the connection.
func (c *Conn) Close() {
	c.closeOnce.Do(func() {
		close(c.done)
		_ = c.conn.Close()
	})
}

// SendPacket queues a copy of packet. Like a UDP socket it never waits: a packet
// the connection has no room for is dropped, and the traffic inside the tunnel
// slows down because of it.
func (c *Conn) SendPacket(packet []byte) {
	if len(packet) == 0 || len(packet) > maxPacket {
		return
	}
	c.sendFrame(packet)
}

func (c *Conn) sendFrame(packet []byte) {
	frame := make([]byte, 2+len(packet))
	binary.BigEndian.PutUint16(frame, uint16(len(packet)))
	copy(frame[2:], packet)
	select {
	case c.queue <- frame:
	default:
	}
}

// writeLoop writes queued frames, as many at a time as are waiting, and pings.
func (c *Conn) writeLoop() {
	defer c.Close()
	ping := time.NewTicker(pingInterval)
	defer ping.Stop()
	w := bufio.NewWriterSize(c.conn, 16*1024)
	for {
		var frame []byte
		select {
		case frame = <-c.queue:
		case <-ping.C:
			frame = []byte{0, 0}
		case <-c.done:
			return
		}
		_ = c.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		for frame != nil {
			if _, err := w.Write(frame); err != nil {
				return
			}
			select {
			case frame = <-c.queue:
			default:
				frame = nil
			}
		}
		if err := w.Flush(); err != nil {
			return
		}
	}
}

// Run calls handle with every packet that arrives until the connection ends, and
// returns why it did. handle must not keep the packet.
func (c *Conn) Run(handle func(packet []byte)) error {
	defer c.Close()
	buf := make([]byte, maxPacket)
	var header [2]byte
	for {
		if err := c.conn.SetReadDeadline(time.Now().Add(readTimeout)); err != nil {
			return err
		}
		if _, err := io.ReadFull(c.r, header[:]); err != nil {
			return err
		}
		n := int(binary.BigEndian.Uint16(header[:]))
		if n > maxPacket {
			return fmt.Errorf("frame of %d bytes is too large", n)
		}
		if _, err := io.ReadFull(c.r, buf[:n]); err != nil {
			return err
		}
		if n > 0 {
			handle(buf[:n])
		}
	}
}
