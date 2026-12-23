package netstack2

import (
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// buildTCPPacket builds a checksummed, payload-free IPv4 TCP packet.
func buildTCPPacket(src, dst netip.AddrPort, flags header.TCPFlags, seq uint32) []byte {
	pkt := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
	ip := header.IPv4(pkt)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(pkt)),
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(src.Addr().As4()),
		DstAddr:     tcpip.AddrFrom4(dst.Addr().As4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	tcp := header.TCP(pkt[header.IPv4MinimumSize:])
	tcp.Encode(&header.TCPFields{SrcPort: src.Port(), DstPort: dst.Port(), SeqNum: seq, DataOffset: header.TCPMinimumSize, Flags: flags, WindowSize: 65535})
	tcp.SetChecksum(^tcp.CalculateChecksum(header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), header.TCPMinimumSize)))
	return pkt
}

func newDNATProxy(t *testing.T, alias netip.Addr, target string) *ProxyHandler {
	t.Helper()
	ph, err := NewProxyHandler(ProxyHandlerOptions{EnableTCP: true, MTU: 1500})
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
	ph := newDNATProxy(t, dst.Addr(), oldTarget)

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
		if !ph.HandleIncomingPacket(buildTCPPacket(src, dst, step.flags, step.seq)) {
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
	ph := newDNATProxy(t, dst.Addr(), target)
	tcp := uint8(header.TCPProtocolNumber)

	ph.HandleIncomingPacket(buildTCPPacket(src, dst, header.TCPFlagSyn, 1))
	first := ph.connectionState(src.Addr().String(), src.Port(), target, dst.Port(), tcp)
	if first == nil {
		t.Fatal("state not found by the rewritten destination")
	}
	setDNATTarget(ph, dst.Addr(), moved)
	ph.HandleIncomingPacket(buildTCPPacket(src, dst, header.TCPFlagSyn, 2))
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
