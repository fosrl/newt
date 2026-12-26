package netstack2

import (
	"encoding/binary"
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// ipPacket is the IP layer of a packet read from the tunnel, for either
// address family.
type ipPacket struct {
	version  int // 4 or 6
	src, dst netip.Addr
	// protocol is the transport protocol: the IPv4 protocol field, or for
	// IPv6 the next header after any extension headers.
	protocol tcpip.TransportProtocolNumber
	// transport is the offset of the transport header, or -1 when the
	// packet carries none (a non-first fragment).
	transport int
}

// networkProtocol is the gVisor network protocol number to inject the
// packet with.
func (ip ipPacket) networkProtocol() tcpip.NetworkProtocolNumber {
	if ip.version == 6 {
		return header.IPv6ProtocolNumber
	}
	return header.IPv4ProtocolNumber
}

// transportHeader returns the transport header and payload, or nil if the
// packet has none or it is shorter than min bytes.
func (ip ipPacket) transportHeader(packet []byte, min int) []byte {
	if ip.transport < 0 || len(packet) < ip.transport+min {
		return nil
	}
	return packet[ip.transport:]
}

// ports returns the TCP or UDP source and destination ports, or zeros for
// any other protocol or a truncated header.
func (ip ipPacket) ports(packet []byte) (src, dst uint16) {
	switch ip.protocol {
	case header.TCPProtocolNumber:
		if t := ip.transportHeader(packet, header.TCPMinimumSize); t != nil {
			h := header.TCP(t)
			return h.SourcePort(), h.DestinationPort()
		}
	case header.UDPProtocolNumber:
		if t := ip.transportHeader(packet, header.UDPMinimumSize); t != nil {
			h := header.UDP(t)
			return h.SourcePort(), h.DestinationPort()
		}
	}
	return 0, 0
}

// isICMP reports whether the packet is ICMP for its own address family.
func (ip ipPacket) isICMP() bool {
	if ip.version == 6 {
		return ip.protocol == header.ICMPv6ProtocolNumber
	}
	return ip.protocol == header.ICMPv4ProtocolNumber
}

// maxIPv6ExtensionHeaders bounds the extension header walk in parseIPPacket.
const maxIPv6ExtensionHeaders = 8

// parseIPPacket parses the IPv4 or IPv6 header of packet. For IPv6 it skips
// the extension headers that can precede the transport header (hop-by-hop,
// routing, destination options, fragment and authentication).
func parseIPPacket(packet []byte) (ipPacket, bool) {
	if len(packet) == 0 {
		return ipPacket{}, false
	}

	switch packet[0] >> 4 {
	case 4:
		if len(packet) < header.IPv4MinimumSize {
			return ipPacket{}, false
		}
		h := header.IPv4(packet)
		headerLen := int(h.HeaderLength())
		if headerLen < header.IPv4MinimumSize || headerLen > len(packet) {
			return ipPacket{}, false
		}
		transport := headerLen
		if h.FragmentOffset() != 0 {
			transport = -1
		}
		return ipPacket{
			version:   4,
			src:       netip.AddrFrom4(h.SourceAddress().As4()),
			dst:       netip.AddrFrom4(h.DestinationAddress().As4()),
			protocol:  h.TransportProtocol(),
			transport: transport,
		}, true

	case 6:
		if len(packet) < header.IPv6MinimumSize {
			return ipPacket{}, false
		}
		h := header.IPv6(packet)
		ip := ipPacket{
			version:   6,
			src:       netip.AddrFrom16(h.SourceAddress().As16()),
			dst:       netip.AddrFrom16(h.DestinationAddress().As16()),
			transport: header.IPv6MinimumSize,
		}
		next := h.NextHeader()
		for i := 0; i < maxIPv6ExtensionHeaders; i++ {
			off := ip.transport
			switch tcpip.TransportProtocolNumber(next) {
			case tcpip.TransportProtocolNumber(header.IPv6HopByHopOptionsExtHdrIdentifier),
				tcpip.TransportProtocolNumber(header.IPv6RoutingExtHdrIdentifier),
				tcpip.TransportProtocolNumber(header.IPv6DestinationOptionsExtHdrIdentifier):
				if len(packet) < off+2 {
					return ipPacket{}, false
				}
				next = packet[off]
				ip.transport = off + (int(packet[off+1])+1)*8
			case tcpip.TransportProtocolNumber(header.IPv6FragmentExtHdrIdentifier):
				if len(packet) < off+8 {
					return ipPacket{}, false
				}
				next = packet[off]
				// The fragment offset is the upper 13 bits of bytes 2-3.
				fragmentOffset := binary.BigEndian.Uint16(packet[off+2:]) >> 3
				ip.transport = off + 8
				if fragmentOffset != 0 {
					ip.protocol = tcpip.TransportProtocolNumber(next)
					ip.transport = -1
					return ip, true
				}
			case 51: // authentication header
				if len(packet) < off+2 {
					return ipPacket{}, false
				}
				next = packet[off]
				ip.transport = off + (int(packet[off+1])+2)*4
			default:
				ip.protocol = tcpip.TransportProtocolNumber(next)
				if ip.transport > len(packet) {
					return ipPacket{}, false
				}
				return ip, true
			}
			if ip.transport > len(packet) {
				return ipPacket{}, false
			}
		}
		return ipPacket{}, false
	}

	return ipPacket{}, false
}

// rewritePacketAddress replaces the source (when source is true) or destination
// address of pkt, which ip was parsed from, by addr. addr must be of the
// packet's own address family. The IPv4 header checksum and the TCP or UDP
// checksum, whose pseudo header covers the addresses, are updated
// incrementally (RFC 1624), so fragments and packets with options keep
// correct checksums. Returns false and leaves the packet alone if addr is of
// the other family.
func rewritePacketAddress(pkt []byte, ip ipPacket, addr netip.Addr, source bool) bool {
	addr = addr.Unmap()
	if (ip.version == 4) != addr.Is4() {
		return false
	}

	var oldBuf, newBuf [16]byte
	var old, newBytes []byte
	if ip.version == 4 {
		off := 16 // destination address
		if source {
			off = 12
		}
		a4 := addr.As4()
		newBytes = newBuf[:copy(newBuf[:], a4[:])]
		old = oldBuf[:copy(oldBuf[:], pkt[off:off+4])]
		copy(pkt[off:off+4], newBytes)
		h := header.IPv4(pkt)
		h.SetChecksum(^checksumUpdate(^h.Checksum(), old, newBytes))
	} else {
		off := 24 // destination address
		if source {
			off = 8
		}
		newBuf = addr.As16()
		newBytes = newBuf[:]
		old = oldBuf[:copy(oldBuf[:], pkt[off:off+16])]
		copy(pkt[off:off+16], newBytes)
	}

	// Only the first fragment carries the transport header, and only its
	// checksum covers the pseudo header; it is updated the same way.
	switch ip.protocol {
	case header.TCPProtocolNumber:
		if t := ip.transportHeader(pkt, header.TCPMinimumSize); t != nil {
			h := header.TCP(t)
			h.SetChecksum(^checksumUpdate(^h.Checksum(), old, newBytes))
		}
	case header.UDPProtocolNumber:
		if t := ip.transportHeader(pkt, header.UDPMinimumSize); t != nil {
			h := header.UDP(t)
			// A zero UDP checksum over IPv4 means none was computed.
			if h.Checksum() != 0 || ip.version == 6 {
				sum := ^checksumUpdate(^h.Checksum(), old, newBytes)
				if sum == 0 {
					sum = 0xffff
				}
				h.SetChecksum(sum)
			}
		}
	case header.ICMPv6ProtocolNumber:
		// ICMPv6, unlike ICMPv4, includes the pseudo header in its checksum.
		if ip.version == 6 {
			if t := ip.transportHeader(pkt, header.ICMPv6MinimumSize); t != nil {
				h := header.ICMPv6(t)
				h.SetChecksum(^checksumUpdate(^h.Checksum(), old, newBytes))
			}
		}
	}

	return true
}

// checksumUpdate applies the change of old to new (equal-length, even-length
// byte slices) to the ones' complement sum sum, as in RFC 1624 eqn. 3 before
// the final complement: sum' = sum + ~old + new.
func checksumUpdate(sum uint16, old, new []byte) uint16 {
	acc := uint32(sum)
	for i := 0; i+1 < len(old); i += 2 {
		acc += uint32(^binary.BigEndian.Uint16(old[i:])) & 0xffff
		acc += uint32(binary.BigEndian.Uint16(new[i:]))
	}
	for acc>>16 != 0 {
		acc = (acc & 0xffff) + (acc >> 16)
	}
	return uint16(acc)
}
