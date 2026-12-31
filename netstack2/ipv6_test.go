package netstack2

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// buildTCPSyn builds a checksummed TCP SYN from src:srcPort to dst:dstPort,
// over IPv4 or IPv6 by the addresses' family. With withExtHeader, an IPv6
// packet carries a destination options header (8 bytes of padding) before
// the TCP header.
func buildTCPSyn(t *testing.T, src, dst netip.Addr, srcPort, dstPort uint16, withExtHeader bool) []byte {
	t.Helper()

	tcpLen := header.TCPMinimumSize
	var pkt []byte
	var tcpOff int
	var srcA, dstA tcpip.Address

	if src.Is4() {
		tcpOff = header.IPv4MinimumSize
		pkt = make([]byte, tcpOff+tcpLen)
		srcA, dstA = tcpip.AddrFrom4(src.As4()), tcpip.AddrFrom4(dst.As4())
		ip := header.IPv4(pkt)
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(pkt)),
			TTL:         64,
			Protocol:    uint8(header.TCPProtocolNumber),
			SrcAddr:     srcA,
			DstAddr:     dstA,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
	} else {
		ext := 0
		if withExtHeader {
			ext = 8
		}
		tcpOff = header.IPv6MinimumSize + ext
		pkt = make([]byte, tcpOff+tcpLen)
		srcA, dstA = tcpip.AddrFrom16(src.As16()), tcpip.AddrFrom16(dst.As16())
		next := header.TCPProtocolNumber
		if withExtHeader {
			next = tcpip.TransportProtocolNumber(header.IPv6DestinationOptionsExtHdrIdentifier)
			// next header TCP, length 0 (8 bytes), PadN option filling the rest
			copy(pkt[header.IPv6MinimumSize:], []byte{uint8(header.TCPProtocolNumber), 0, 1, 4, 0, 0, 0, 0})
		}
		header.IPv6(pkt).Encode(&header.IPv6Fields{
			PayloadLength:     uint16(len(pkt) - header.IPv6MinimumSize),
			TransportProtocol: next,
			HopLimit:          64,
			SrcAddr:           srcA,
			DstAddr:           dstA,
		})
	}

	tcp := header.TCP(pkt[tcpOff:])
	tcp.Encode(&header.TCPFields{
		SrcPort:    srcPort,
		DstPort:    dstPort,
		SeqNum:     1,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn,
		WindowSize: 65535,
	})
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, srcA, dstA, uint16(tcpLen))
	tcp.SetChecksum(^checksum.Checksum(pkt[tcpOff:], xsum))

	return pkt
}

// tcpChecksumValid reports whether the TCP checksum of a packet built by
// buildTCPSyn (no payload) is valid for its current addresses.
func tcpChecksumValid(t *testing.T, pkt []byte) bool {
	t.Helper()
	ip, ok := parseIPPacket(pkt)
	if !ok {
		t.Fatal("parseIPPacket failed")
	}
	tcp := header.TCP(pkt[ip.transport:])
	var srcA, dstA tcpip.Address
	if ip.version == 4 {
		srcA, dstA = tcpip.AddrFrom4(ip.src.As4()), tcpip.AddrFrom4(ip.dst.As4())
	} else {
		srcA, dstA = tcpip.AddrFrom16(ip.src.As16()), tcpip.AddrFrom16(ip.dst.As16())
	}
	return tcp.IsChecksumValid(srcA, dstA, 0, 0)
}

func TestParseIPPacket(t *testing.T) {
	src6 := netip.MustParseAddr("fd50:616e:676f::6464:8005")
	dst6 := netip.MustParseAddr("2001:db8::10")

	for _, tc := range []struct {
		name          string
		pkt           []byte
		wantVersion   int
		wantTransport int
		wantSrc       netip.Addr
	}{
		{"ipv4", buildTCPSyn(t, netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("10.20.0.1"), 4000, 80, false), 4, header.IPv4MinimumSize, netip.MustParseAddr("10.0.0.5")},
		{"ipv6", buildTCPSyn(t, src6, dst6, 4000, 80, false), 6, header.IPv6MinimumSize, src6},
		{"ipv6 with destination options", buildTCPSyn(t, src6, dst6, 4000, 80, true), 6, header.IPv6MinimumSize + 8, src6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ip, ok := parseIPPacket(tc.pkt)
			if !ok {
				t.Fatal("parseIPPacket failed")
			}
			if ip.version != tc.wantVersion || ip.transport != tc.wantTransport || ip.src != tc.wantSrc {
				t.Errorf("got version %d transport %d src %s, want %d %d %s", ip.version, ip.transport, ip.src, tc.wantVersion, tc.wantTransport, tc.wantSrc)
			}
			if ip.protocol != header.TCPProtocolNumber {
				t.Errorf("protocol = %d, want TCP", ip.protocol)
			}
			if sp, dp := ip.ports(tc.pkt); sp != 4000 || dp != 80 {
				t.Errorf("ports = %d, %d, want 4000, 80", sp, dp)
			}
		})
	}

	if _, ok := parseIPPacket([]byte{0x60, 0, 0}); ok {
		t.Error("truncated IPv6 header parsed")
	}
}

func TestRewritePacketAddressKeepsChecksumsValid(t *testing.T) {
	for _, tc := range []struct {
		name          string
		src, dst, new netip.Addr
		ext           bool
	}{
		{"ipv4", netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("10.20.0.1"), netip.MustParseAddr("192.168.1.9"), false},
		{"ipv6", netip.MustParseAddr("fd50:616e:676f::6464:8005"), netip.MustParseAddr("fd00:aaaa::1"), netip.MustParseAddr("2001:db8:1234::77"), false},
		{"ipv6 with extension header", netip.MustParseAddr("fd50:616e:676f::6464:8005"), netip.MustParseAddr("fd00:aaaa::1"), netip.MustParseAddr("2001:db8::77"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkt := buildTCPSyn(t, tc.src, tc.dst, 4000, 443, tc.ext)
			if !tcpChecksumValid(t, pkt) {
				t.Fatal("test packet has an invalid checksum")
			}

			out := rewritten(t, pkt, tc.new, false)
			if out == nil {
				t.Fatal("rewriting failed")
			}
			ip, _ := parseIPPacket(out)
			if ip.dst != tc.new {
				t.Errorf("destination = %s, want %s", ip.dst, tc.new)
			}
			if !tcpChecksumValid(t, out) {
				t.Error("TCP checksum invalid after destination rewrite")
			}
			if ip.version == 4 && !header.IPv4(out).IsChecksumValid() {
				t.Error("IPv4 header checksum invalid after rewrite")
			}

			back := rewritten(t, out, tc.src, true)
			if ip, _ := parseIPPacket(back); ip.src != tc.src {
				t.Errorf("source = %s, want %s", ip.src, tc.src)
			}
			if !tcpChecksumValid(t, back) {
				t.Error("TCP checksum invalid after source rewrite")
			}
		})
	}

	pkt := buildTCPSyn(t, netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("10.20.0.1"), 4000, 80, false)
	if ip, _ := parseIPPacket(pkt); rewritePacketAddress(pkt, ip, netip.MustParseAddr("2001:db8::1"), false) {
		t.Error("rewriting an IPv4 packet to an IPv6 address should fail")
	}
}

func newTestProxyHandler(t *testing.T) *ProxyHandler {
	t.Helper()
	ph, err := NewProxyHandler(ProxyHandlerOptions{EnableTCP: true, EnableUDP: true, EnableICMP: true, MTU: 1500})
	if err != nil {
		t.Fatalf("NewProxyHandler: %v", err)
	}
	if err := ph.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	t.Cleanup(func() { ph.Close() })
	return ph
}

func TestHandleIncomingPacket_IPv6Resource(t *testing.T) {
	ph := newTestProxyHandler(t)

	client := netip.MustParseAddr("fd50:616e:676f::6464:8005")
	resource := netip.MustParseAddr("2001:db8::10")
	ph.AddSubnetRule(SubnetRule{
		SourcePrefix: netip.PrefixFrom(client, 128),
		DestPrefix:   netip.MustParsePrefix("2001:db8::/64"),
		PortRanges:   []PortRange{{Min: 443, Max: 443, Protocol: "tcp"}},
	})

	if !ph.HandleIncomingPacket(buildTCPSyn(t, client, resource, 4000, 443, false)) {
		t.Error("IPv6 TCP packet to an allowed resource port was not proxied")
	}
	if ph.HandleIncomingPacket(buildTCPSyn(t, client, resource, 4000, 22, false)) {
		t.Error("IPv6 TCP packet to a port outside the rule was proxied")
	}
	other := netip.MustParseAddr("fd50:616e:676f::6464:8006")
	if ph.HandleIncomingPacket(buildTCPSyn(t, other, resource, 4000, 443, false)) {
		t.Error("IPv6 TCP packet from a client without access was proxied")
	}
}

func TestHandleIncomingPacket_IPv6DNATRewritesPacket(t *testing.T) {
	ph := newTestProxyHandler(t)

	client := netip.MustParseAddr("fd50:616e:676f::6464:8005")
	alias := netip.MustParseAddr("fd00:1::5")
	target := netip.MustParseAddr("2001:db8::10")
	ph.AddSubnetRule(SubnetRule{
		SourcePrefix: netip.PrefixFrom(client, 128),
		DestPrefix:   netip.PrefixFrom(alias, 128),
		RewriteTo:    target.String() + "/128",
	})

	if !ph.HandleIncomingPacket(buildTCPSyn(t, client, alias, 4000, 80, false)) {
		t.Fatal("packet was not proxied")
	}
	if got, ok := ph.LookupDestinationRewrite(client.String(), alias.String(), 80, uint8(header.TCPProtocolNumber)); !ok || got != target {
		t.Errorf("rewrite table = %s, %v, want %s", got, ok, target)
	}
}

// An IPv4 alias address for an IPv6-only host can't be rewritten in the
// packet; it must be left for the handlers, which dial the target from the
// rewrite table.
func TestHandleIncomingPacket_CrossFamilyRewriteUsesTable(t *testing.T) {
	ph := newTestProxyHandler(t)

	client := netip.MustParseAddr("100.90.128.5")
	alias := netip.MustParseAddr("100.96.128.10")
	target := netip.MustParseAddr("2001:db8::10")
	ph.AddSubnetRule(SubnetRule{
		SourcePrefix: netip.PrefixFrom(client, 32),
		DestPrefix:   netip.PrefixFrom(alias, 32),
		RewriteTo:    target.String() + "/128",
	})

	if !ph.HandleIncomingPacket(buildTCPSyn(t, client, alias, 4000, 22, false)) {
		t.Fatal("IPv4 packet for an IPv6 target was not proxied")
	}
	if got, ok := ph.LookupDestinationRewrite(client.String(), alias.String(), 22, uint8(header.TCPProtocolNumber)); !ok || got != target {
		t.Errorf("rewrite table = %s, %v, want %s", got, ok, target)
	}
}

func TestHandleIncomingPacket_IPv6LinkTrafficNotProxied(t *testing.T) {
	ph := newTestProxyHandler(t)

	client := netip.MustParseAddr("fd50:616e:676f::6464:8005")
	tunnelIP := netip.MustParseAddr("fd50:616e:676f::6464:8001")
	ph.SetLocalAddresses([]netip.Addr{tunnelIP})
	ph.AddSubnetRule(SubnetRule{
		SourcePrefix: netip.PrefixFrom(client, 128),
		DestPrefix:   netip.MustParsePrefix("::/0"),
	})

	for _, dst := range []string{"ff02::fb", "fe80::1", "fd50:616e:676f::6464:8001"} {
		if ph.HandleIncomingPacket(buildTCPSyn(t, client, netip.MustParseAddr(dst), 4000, 5353, false)) {
			t.Errorf("packet to %s matched the ::/0 exit node rule", dst)
		}
	}
	if !ph.HandleIncomingPacket(buildTCPSyn(t, client, netip.MustParseAddr("2606:4700::1111"), 4000, 443, false)) {
		t.Error("packet to an internet address should match the ::/0 exit node rule")
	}
}

func TestPickRewriteAddress(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.1")
	v6 := netip.MustParseAddr("2001:db8::1")
	both := []netip.Addr{v6, v4}

	if got, _ := pickRewriteAddress(both, netip.MustParseAddr("100.96.128.10")); got != v4 {
		t.Errorf("IPv4 packet: got %s, want %s", got, v4)
	}
	if got, _ := pickRewriteAddress(both, netip.MustParseAddr("fd00::1")); got != v6 {
		t.Errorf("IPv6 packet: got %s, want %s", got, v6)
	}
	if got, _ := pickRewriteAddress([]netip.Addr{v6}, netip.MustParseAddr("100.96.128.10")); got != v6 {
		t.Errorf("IPv6-only host for an IPv4 packet: got %s, want %s", got, v6)
	}
	if _, ok := pickRewriteAddress(nil, v4); ok {
		t.Error("no addresses should not pick one")
	}
}

func TestBuildICMPv6EchoReply(t *testing.T) {
	src := netip.MustParseAddr("2001:db8::10")
	dst := netip.MustParseAddr("fd50:616e:676f::6464:8005")
	payload := []byte("ping payload")

	pkt := buildICMPv6EchoReply(src, dst, 7, 9, payload)

	ip, ok := parseIPPacket(pkt)
	if !ok || ip.version != 6 || ip.protocol != header.ICMPv6ProtocolNumber {
		t.Fatalf("parsed %+v, %v", ip, ok)
	}
	if ip.src != src || ip.dst != dst {
		t.Errorf("addresses %s -> %s, want %s -> %s", ip.src, ip.dst, src, dst)
	}
	icmp := header.ICMPv6(pkt[ip.transport:])
	if icmp.Type() != header.ICMPv6EchoReply || icmp.Ident() != 7 || icmp.Sequence() != 9 {
		t.Errorf("type %d ident %d seq %d", icmp.Type(), icmp.Ident(), icmp.Sequence())
	}
	want := header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header:      icmp[:header.ICMPv6EchoMinimumSize],
		Src:         tcpip.AddrFrom16(src.As16()),
		Dst:         tcpip.AddrFrom16(dst.As16()),
		PayloadCsum: checksum.Checksum(payload, 0),
		PayloadLen:  len(payload),
	})
	if got := icmp.Checksum(); got != want {
		t.Errorf("ICMPv6 checksum = %#x, want %#x", got, want)
	}
}

// ICMPv6 other than echo requests (neighbor discovery, errors) is never
// proxied, even under a catch-all rule.
func TestHandleIncomingPacket_ICMPv6NonEchoNotProxied(t *testing.T) {
	ph := newTestProxyHandler(t)

	client := netip.MustParseAddr("fd50:616e:676f::6464:8005")
	target := netip.MustParseAddr("2001:db8::10")
	ph.AddSubnetRule(SubnetRule{
		SourcePrefix: netip.PrefixFrom(client, 128),
		DestPrefix:   netip.MustParsePrefix("::/0"),
	})

	pkt := buildICMPv6EchoReply(client, target, 1, 1, nil) // an echo reply, from client to target
	if ph.HandleIncomingPacket(pkt) {
		t.Error("ICMPv6 echo reply from the client was proxied")
	}
}

// An IPv6 SYN to an alias address is answered by the proxy stack with a
// SYN-ACK that comes back out of the tunnel from the alias (the reverse NAT
// of the rewrite to the target), addressed to the client.
func TestProxyStackAnswersIPv6SynThroughDNAT(t *testing.T) {
	ph := newTestProxyHandler(t)

	client := netip.MustParseAddr("fd50:616e:676f::6464:8005")
	alias := netip.MustParseAddr("fd00:1::5")
	target := netip.MustParseAddr("2001:db8::10")
	ph.AddSubnetRule(SubnetRule{
		SourcePrefix: netip.PrefixFrom(client, 128),
		DestPrefix:   netip.PrefixFrom(alias, 128),
		RewriteTo:    target.String() + "/128",
	})

	if !ph.HandleIncomingPacket(buildTCPSyn(t, client, alias, 40000, 8443, false)) {
		t.Fatal("SYN was not proxied")
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		pkt := readOutgoing(ph)
		if pkt == nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		ip, ok := parseIPPacket(pkt)
		if !ok || ip.version != 6 || ip.protocol != header.TCPProtocolNumber {
			continue
		}
		tcp := header.TCP(pkt[ip.transport:])
		if tcp.Flags() != header.TCPFlagSyn|header.TCPFlagAck {
			continue
		}
		if ip.src != alias || ip.dst != client {
			t.Errorf("SYN-ACK %s -> %s, want %s -> %s", ip.src, ip.dst, alias, client)
		}
		if tcp.SourcePort() != 8443 || tcp.DestinationPort() != 40000 {
			t.Errorf("SYN-ACK ports %d -> %d", tcp.SourcePort(), tcp.DestinationPort())
		}
		if !tcp.IsChecksumValid(tcpip.AddrFrom16(ip.src.As16()), tcpip.AddrFrom16(ip.dst.As16()), 0, 0) {
			t.Error("SYN-ACK checksum invalid after reverse NAT")
		}
		return
	}
	t.Fatal("no SYN-ACK came out of the proxy stack")
}

// rewritten returns a copy of pkt with its source or destination replaced.
func rewritten(t *testing.T, pkt []byte, addr netip.Addr, source bool) []byte {
	t.Helper()
	ip, ok := parseIPPacket(pkt)
	if !ok {
		t.Fatal("invalid packet")
	}
	out := bytes.Clone(pkt)
	if !rewritePacketAddress(out, ip, addr, source) {
		return nil
	}
	return out
}
