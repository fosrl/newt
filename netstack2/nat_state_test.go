package netstack2

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// buildTransportPacket builds a checksummed, payload-free IPv4 TCP or UDP packet.
func buildTransportPacket(proto tcpip.TransportProtocolNumber, src, dst netip.AddrPort, flags header.TCPFlags, seq uint32) []byte {
	size := header.TCPMinimumSize
	if proto == header.UDPProtocolNumber {
		size = header.UDPMinimumSize
	}
	pkt := make([]byte, header.IPv4MinimumSize+size)
	ip := header.IPv4(pkt)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(pkt)),
		TTL:         64,
		Protocol:    uint8(proto),
		SrcAddr:     tcpip.AddrFrom4(src.Addr().As4()),
		DstAddr:     tcpip.AddrFrom4(dst.Addr().As4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	sum := header.PseudoHeaderChecksum(proto, ip.SourceAddress(), ip.DestinationAddress(), uint16(size))
	if proto == header.UDPProtocolNumber {
		udp := header.UDP(pkt[header.IPv4MinimumSize:])
		udp.Encode(&header.UDPFields{SrcPort: src.Port(), DstPort: dst.Port(), Length: uint16(size)})
		udp.SetChecksum(^udp.CalculateChecksum(sum))
	} else {
		tcp := header.TCP(pkt[header.IPv4MinimumSize:])
		tcp.Encode(&header.TCPFields{SrcPort: src.Port(), DstPort: dst.Port(), SeqNum: seq, DataOffset: header.TCPMinimumSize, Flags: flags, WindowSize: 65535})
		tcp.SetChecksum(^tcp.CalculateChecksum(sum))
	}
	return pkt
}

func newDNATProxy(t *testing.T, opts ProxyHandlerOptions, alias netip.Addr, target string) *ProxyHandler {
	t.Helper()
	opts.MTU = 1500
	ph, err := NewProxyHandler(opts)
	if err != nil {
		t.Fatalf("NewProxyHandler: %v", err)
	}
	if err := ph.Initialize(noopNotification{}); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	t.Cleanup(func() { ph.Close() })
	setDNATTarget(ph, alias, target)
	return ph
}

func setDNATTarget(ph *ProxyHandler, alias netip.Addr, target string) {
	ph.ReplaceAllSubnetRules([]SubnetRule{{
		SourcePrefix: netip.MustParsePrefix("10.0.0.0/24"),
		DestPrefix:   netip.PrefixFrom(alias, 32),
		RewriteTo:    target + "/32",
	}})
}

// A target that moves (a container restarted with another IP, say) has to be
// followed by new connections, including those that reuse a source port.
func TestTCPSourcePortReuseFollowsMovedTarget(t *testing.T) {
	const oldTarget, newTarget = "203.0.113.33", "203.0.113.32"
	src := netip.MustParseAddrPort("10.0.0.5:51840")
	dst := netip.MustParseAddrPort("10.20.20.9:4570")
	ph := newDNATProxy(t, ProxyHandlerOptions{EnableTCP: true}, dst.Addr(), oldTarget)

	key := connKey{srcIP: src.Addr().String(), srcPort: src.Port(), dstIP: dst.Addr().String(), dstPort: dst.Port(), proto: uint8(header.TCPProtocolNumber)}
	for _, step := range []struct {
		name  string
		flags header.TCPFlags
		seq   uint32
		move  bool
		want  string
	}{
		{"first connection", header.TCPFlagSyn, 1000, false, oldTarget},
		{"retransmitted SYN after the move", header.TCPFlagSyn, 1000, true, oldTarget},
		{"later packet of the first connection", header.TCPFlagAck, 1001, false, oldTarget},
		{"new connection on the same port", header.TCPFlagSyn, 9000, false, newTarget},
		{"later packet of the new connection", header.TCPFlagAck, 9001, false, newTarget},
	} {
		if step.move {
			setDNATTarget(ph, dst.Addr(), newTarget)
		}
		if !ph.HandleIncomingPacket(buildTransportPacket(header.TCPProtocolNumber, src, dst, step.flags, step.seq)) {
			t.Fatalf("%s: packet was not handled", step.name)
		}
		ph.natMu.RLock()
		got := ph.natTable[key].rewrittenTo.String()
		ph.natMu.RUnlock()
		if got != step.want {
			t.Errorf("%s: sent to %s, want %s", step.name, got, step.want)
		}
	}
}

// A handler sees the rewritten destination, yet has to find and release the
// state stored under the original one - and only its own.
func TestReleaseConnectionState(t *testing.T) {
	const target, moved = "203.0.113.33", "203.0.113.32"
	src := netip.MustParseAddrPort("10.0.0.5:51840")
	dst := netip.MustParseAddrPort("10.20.20.9:4570")
	ph := newDNATProxy(t, ProxyHandlerOptions{EnableTCP: true}, dst.Addr(), target)
	tcp := uint8(header.TCPProtocolNumber)

	ph.HandleIncomingPacket(buildTransportPacket(header.TCPProtocolNumber, src, dst, header.TCPFlagSyn, 1))
	first := ph.connectionState(src.Addr().String(), src.Port(), target, dst.Port(), tcp)
	if first == nil {
		t.Fatal("state not found by the rewritten destination")
	}
	setDNATTarget(ph, dst.Addr(), moved)
	ph.HandleIncomingPacket(buildTransportPacket(header.TCPProtocolNumber, src, dst, header.TCPFlagSyn, 2))
	second := ph.connectionState(src.Addr().String(), src.Port(), moved, dst.Port(), tcp)
	if second == nil || second == first {
		t.Fatal("new connection did not get its own state")
	}

	ph.releaseConnectionState(first)
	if ph.natTable[second.key] != second || ph.reverseNatTable[second.reverseKey] != second {
		t.Error("releasing the old connection removed the new connection's state")
	}
	ph.releaseConnectionState(second)
	if n, r := len(ph.natTable), len(ph.reverseNatTable); n != 0 || r != 0 {
		t.Errorf("%d NAT and %d reverse NAT entries left, want none", n, r)
	}
}

// Closing has to reach the client through the reverse NAT, after which the
// same source port can connect again.
func TestDNATConnectionClosesCleanlyAndPortIsReusable(t *testing.T) {
	target := nonLoopbackIPv4(t)
	ln, err := net.Listen("tcp4", net.JoinHostPort(target.String(), "0"))
	if err != nil {
		t.Skipf("cannot listen on %s: %v", target, err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 4)
				if _, err := io.ReadFull(conn, buf); err == nil {
					conn.Write(buf)
				}
			}()
		}
	}()

	clientAddr, alias := netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("10.20.20.9")
	client, clientNet, err := CreateNetTUNWithOptions([]netip.Addr{clientAddr}, nil, 1280, NetTunOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, serverNet, err := CreateNetTUNWithOptions([]netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil, 1280, NetTunOptions{EnableTCPProxy: true})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	serverNet.AddProxySubnetRule(SubnetRule{
		SourcePrefix: netip.MustParsePrefix("10.0.0.0/24"),
		DestPrefix:   netip.PrefixFrom(alias, 32),
		RewriteTo:    target.String() + "/32",
	})
	// The proxy closes first here, and gVisor drops a SYN that hits an endpoint
	// in TIME_WAIT unless a listener takes it over, which a forwarder is not.
	timeWait := tcpip.TCPTimeWaitTimeoutOption(100 * time.Millisecond)
	if err := serverNet.GetProxyHandler().proxyStack.SetTransportProtocolOption(header.TCPProtocolNumber, &timeWait); err != nil {
		t.Fatal(err)
	}
	pump := func(from, to interface {
		Read([][]byte, []int, int) (int, error)
		Write([][]byte, int) (int, error)
	}) {
		buf, sizes := make([]byte, 2048), make([]int, 1)
		for {
			if _, err := from.Read([][]byte{buf}, sizes, 0); err != nil {
				return
			}
			to.Write([][]byte{append([]byte(nil), buf[:sizes[0]]...)}, 0)
		}
	}
	go pump(client, server)
	go pump(server, client)

	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	for i := 0; i < 2; i++ {
		conn, err := dialFrom(clientNet, netip.AddrPortFrom(clientAddr, 51840), netip.AddrPortFrom(alias, port))
		if err != nil {
			t.Fatalf("connection %d: %v", i+1, err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatalf("connection %d: write: %v", i+1, err)
		}
		// Ends only once the server's FIN has been translated back.
		got, err := io.ReadAll(conn)
		if err != nil || string(got) != "ping" {
			t.Fatalf("connection %d: read %q, %v", i+1, got, err)
		}
		conn.Close()
		time.Sleep(500 * time.Millisecond)
	}
}

func dialFrom(n *Net, local, remote netip.AddrPort) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	laddr, _ := convertToFullAddr(local)
	raddr, proto := convertToFullAddr(remote)
	return gonet.DialTCPWithBind(ctx, n.stack, laddr, raddr, proto)
}

func nonLoopbackIPv4(t *testing.T) netip.Addr {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Skip(err)
	}
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipNet.IP.To4()); ok && ip.IsGlobalUnicast() {
				return ip
			}
		}
	}
	t.Skip("no non-loopback IPv4 address")
	return netip.Addr{}
}
