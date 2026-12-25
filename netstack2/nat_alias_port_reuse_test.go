package netstack2

import (
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func aliasTCPPacket(src, dst netip.Addr, srcPort, dstPort uint16, seq uint32, flags header.TCPFlags) []byte {
	const total = header.IPv4MinimumSize + header.TCPMinimumSize
	pkt := make([]byte, total)
	ip := header.IPv4(pkt)
	ip.Encode(&header.IPv4Fields{
		TotalLength: total,
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(src.As4()),
		DstAddr:     tcpip.AddrFrom4(dst.As4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	tcp := header.TCP(pkt[header.IPv4MinimumSize:])
	tcp.Encode(&header.TCPFields{
		SrcPort: srcPort, DstPort: dstPort, SeqNum: seq,
		DataOffset: header.TCPMinimumSize, Flags: flags, WindowSize: 65535,
	})
	sum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), header.TCPMinimumSize)
	tcp.SetChecksum(^tcp.CalculateChecksum(checksum.Checksum(nil, sum)))
	return pkt
}

// Two aliases of one destination share the client's address, source port and
// rewritten destination, so they share one reverse NAT entry. A client that
// reuses a source port must get its SYN-ACK from the alias it dialed, whichever
// alias used the port before. Otherwise it drops the SYN-ACK and hangs.
func TestSourcePortReuseAcrossAliasesOfOneDestination(t *testing.T) {
	ph, err := NewProxyHandler(ProxyHandlerOptions{EnableTCP: true, MTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	if err := ph.Initialize(noopNotification{}); err != nil {
		t.Fatal(err)
	}
	defer ph.Close()
	client, a, b, _ := addTwoAliases(ph)

	const srcPort, dstPort = 52000, 443
	for i, alias := range []netip.Addr{a, a, b, a, b, b, a} {
		seq := uint32(1000 * (i + 1))
		syn := func() {
			if !ph.HandleIncomingPacket(aliasTCPPacket(client, alias, srcPort, dstPort, seq, header.TCPFlagSyn)) {
				t.Fatalf("connection %d: SYN to %s matched no rule", i, alias)
			}
		}
		if got := synAckSource(t, ph, seq+1, syn); got != alias {
			t.Fatalf("connection %d: dialed %s, SYN-ACK came from %s", i, alias, got)
		}
		// End the connection, so that the next one finds the port free.
		ph.HandleIncomingPacket(aliasTCPPacket(client, alias, srcPort, dstPort, seq+1, header.TCPFlagRst))
	}
}

// synAckSource sends the SYN, again every 200 ms as a client does while the
// port's last connection is still ending, and returns the source of the SYN-ACK
// that acknowledges it.
func synAckSource(t *testing.T, ph *ProxyHandler, ack uint32, syn func()) netip.Addr {
	t.Helper()
	var sent time.Time
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if time.Since(sent) >= 200*time.Millisecond {
			syn()
			sent = time.Now()
		}
		view := ph.ReadOutgoingPacket()
		if view == nil {
			continue
		}
		pkt := view.AsSlice()
		tcp := header.TCP(pkt[header.IPv4MinimumSize:])
		if tcp.Flags() == header.TCPFlagSyn|header.TCPFlagAck && tcp.AckNumber() == ack {
			return netip.AddrFrom4(header.IPv4(pkt).SourceAddress().As4())
		}
	}
	t.Fatal("no SYN-ACK in 10 s")
	return netip.Addr{}
}

// UDP has no mark for a new flow, so every datagram counts. The replies to the
// latest datagram must come from the alias that it was sent to, also while the
// session of the other alias is still open.
func TestUDPSourcePortReuseAcrossAliasesOfOneDestination(t *testing.T) {
	ph, err := NewProxyHandler(ProxyHandlerOptions{EnableUDP: true, MTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	if err := ph.Initialize(noopNotification{}); err != nil {
		t.Fatal(err)
	}
	defer ph.Close()
	client, a, b, target := addTwoAliases(ph)

	const srcPort, dstPort = 52000, 53
	for i, alias := range []netip.Addr{a, b, a, b, b, a} {
		if !ph.HandleIncomingPacket(aliasUDPPacket(client, alias, srcPort, dstPort)) {
			t.Fatalf("datagram %d: to %s matched no rule", i, alias)
		}
		ph.natMu.RLock()
		entry := ph.reverseNatTable[reverseConnKey{
			rewrittenTo:     target.String(),
			originalSrcIP:   client.String(),
			originalSrcPort: srcPort,
			originalDstPort: dstPort,
			proto:           uint8(header.UDPProtocolNumber),
		}]
		ph.natMu.RUnlock()
		if entry == nil {
			t.Fatalf("datagram %d: no reverse NAT entry", i)
		}
		if entry.originalDst != alias {
			t.Fatalf("datagram %d: sent to %s, replies would come from %s", i, alias, entry.originalDst)
		}
	}
}

// addTwoAliases gives a client two aliases, a and b, of one target.
func addTwoAliases(ph *ProxyHandler) (client, a, b, target netip.Addr) {
	client = netip.MustParseAddr("100.64.0.2")
	a, b = netip.MustParseAddr("100.64.1.1"), netip.MustParseAddr("100.64.1.2")
	target = netip.MustParseAddr("203.0.113.50")
	for _, alias := range []netip.Addr{a, b} {
		ph.AddSubnetRule(SubnetRule{
			SourcePrefix: netip.PrefixFrom(client, 32),
			DestPrefix:   netip.PrefixFrom(alias, 32),
			RewriteTo:    target.String() + "/32",
		})
	}
	return client, a, b, target
}

func aliasUDPPacket(src, dst netip.Addr, srcPort, dstPort uint16) []byte {
	const total = header.IPv4MinimumSize + header.UDPMinimumSize
	pkt := make([]byte, total)
	ip := header.IPv4(pkt)
	ip.Encode(&header.IPv4Fields{
		TotalLength: total,
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(src.As4()),
		DstAddr:     tcpip.AddrFrom4(dst.As4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	udp := header.UDP(pkt[header.IPv4MinimumSize:])
	udp.Encode(&header.UDPFields{SrcPort: srcPort, DstPort: dstPort, Length: header.UDPMinimumSize})
	sum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), header.UDPMinimumSize)
	udp.SetChecksum(^udp.CalculateChecksum(sum))
	return pkt
}
