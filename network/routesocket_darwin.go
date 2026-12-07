//go:build darwin

package network

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// Adding and removing routes by writing RTM_ADD/RTM_DELETE messages to a
// routing socket, the same messages route(8) builds and writes, instead of
// starting a route(8) process for each one. A client connecting to thousands
// of sites adds two routes per site, and thousands of process launches take
// about a minute.
//
// The messages copy what route(8) sends for the commands DarwinAddRouteWithSource
// and DarwinRemoveRoute used to run:
//
//	route -q -n add -inet <dst> -interface <ifname> [-ifa <src>]
//	route -q -n add -inet <dst> -gateway <gw> [-ifa <src>]
//	route -q -n delete -inet <dst>
//
// <dst> is either "a.b.c.d/n" (a network route with an explicit netmask, even
// for /32) or a bare address (a host route, RTF_HOST). For -interface, the
// gateway is the interface's own link-layer sockaddr exactly as the kernel
// reports it, which is what route(8) copies out of getifaddrs.

// Fixed layout of struct rt_msghdr on darwin (both amd64 and arm64).
const (
	rtMsghdrLen      = unix.SizeofRtMsghdr // 92
	ifMsghdrLen      = unix.SizeofIfMsghdr // 112
	sockaddrInet4Len = 16
	// sizeof(struct sockaddr_dl). The kernel's ARP code rejects an AF_LINK
	// gateway shorter than this.
	sockaddrDlMinLen = 20
)

// Indexes into the address list of a routing message (RTAX_*).
const (
	rtaxDst     = 0
	rtaxGateway = 1
	rtaxNetmask = 2
	rtaxIfa     = 5
	rtaxMax     = 8
)

var routeSocketSeq atomic.Int32

func darwinRouteSocketAdd(destination, gateway, interfaceName, sourceIP string) error {
	dst, mask, host, err := parseDarwinRouteDestination(destination)
	if err != nil {
		return err
	}

	flags := unix.RTF_UP | unix.RTF_STATIC
	if host {
		flags |= unix.RTF_HOST
	}

	var addrs [rtaxMax][]byte
	addrs[rtaxDst] = sockaddrInet4(dst)
	if mask != nil {
		addrs[rtaxNetmask] = sockaddrInet4(*mask)
	}

	switch {
	case gateway != "":
		gw := net.ParseIP(gateway).To4()
		if gw == nil {
			return fmt.Errorf("%w: gateway %q is not IPv4", errRouteSocketUnsupported, gateway)
		}
		addrs[rtaxGateway] = sockaddrInet4([4]byte(gw))
		flags |= unix.RTF_GATEWAY
	case interfaceName != "":
		sdl, err := interfaceLinkSockaddr(interfaceName)
		if err != nil {
			return err
		}
		addrs[rtaxGateway] = sdl
	default:
		return fmt.Errorf("either gateway or interface must be specified")
	}

	if sourceIP != "" {
		src := net.ParseIP(sourceIP).To4()
		if src == nil {
			return fmt.Errorf("%w: source %q is not IPv4", errRouteSocketUnsupported, sourceIP)
		}
		addrs[rtaxIfa] = sockaddrInet4([4]byte(src))
	}

	return writeRouteMessage(unix.RTM_ADD, flags, addrs)
}

func darwinRouteSocketDelete(destination string) error {
	dst, mask, host, err := parseDarwinRouteDestination(destination)
	if err != nil {
		return err
	}

	// route(8) sends these flags for a delete without -interface; the
	// kernel only looks at RTF_HOST (and drops the netmask if it is set).
	flags := unix.RTF_UP | unix.RTF_STATIC | unix.RTF_GATEWAY
	if host {
		flags |= unix.RTF_HOST
	}

	var addrs [rtaxMax][]byte
	addrs[rtaxDst] = sockaddrInet4(dst)
	if mask != nil {
		addrs[rtaxNetmask] = sockaddrInet4(*mask)
	}

	return writeRouteMessage(unix.RTM_DELETE, flags, addrs)
}

// isRouteSocketExists reports whether err is the kernel saying the route is
// already there - route(8) fails the same way ("File exists").
func isRouteSocketExists(err error) bool { return errors.Is(err, unix.EEXIST) }

// isRouteSocketNotFound reports whether err is the kernel saying there is no
// such route to delete - route(8) fails the same way ("not in table").
func isRouteSocketNotFound(err error) bool { return errors.Is(err, unix.ESRCH) }

// parseDarwinRouteDestination splits a route(8) style IPv4 destination into
// its address and netmask. host is true for a bare address, which route(8)
// adds as a host route with no netmask.
func parseDarwinRouteDestination(destination string) (dst [4]byte, mask *[4]byte, host bool, err error) {
	destination = strings.TrimSpace(destination)
	if strings.Contains(destination, "/") {
		_, ipNet, err := net.ParseCIDR(destination)
		if err != nil {
			return dst, nil, false, fmt.Errorf("%w: %v", errRouteSocketUnsupported, err)
		}
		ip4 := ipNet.IP.To4()
		if ip4 == nil || len(ipNet.Mask) != net.IPv4len {
			return dst, nil, false, fmt.Errorf("%w: %s is not IPv4", errRouteSocketUnsupported, destination)
		}
		m := [4]byte(ipNet.Mask)
		return [4]byte(ip4), &m, false, nil
	}

	ip4 := net.ParseIP(destination).To4()
	if ip4 == nil {
		return dst, nil, false, fmt.Errorf("%w: %q is not an IPv4 address", errRouteSocketUnsupported, destination)
	}
	return [4]byte(ip4), nil, true, nil
}

// sockaddrInet4 encodes a struct sockaddr_in.
func sockaddrInet4(ip [4]byte) []byte {
	b := make([]byte, sockaddrInet4Len)
	b[0] = sockaddrInet4Len
	b[1] = unix.AF_INET
	copy(b[4:8], ip[:])
	return b
}

// interfaceLinkSockaddr returns the interface's AF_LINK sockaddr_dl as the
// kernel reports it in its interface list (the RTA_IFP address of its
// RTM_IFINFO message), which is the same sockaddr getifaddrs returns and
// route(8) copies for -interface.
func interfaceLinkSockaddr(name string) ([]byte, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("failed to get interface %s: %w", name, err)
	}

	rib, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeInterface, ifi.Index)
	if err != nil {
		return nil, fmt.Errorf("%w: interface list for %s: %v", errRouteSocketUnsupported, name, err)
	}

	for len(rib) >= 4 {
		msgLen := int(binary.NativeEndian.Uint16(rib[0:2]))
		if msgLen < 4 || msgLen > len(rib) {
			break
		}
		msg := rib[:msgLen]
		rib = rib[msgLen:]

		if msg[2] != unix.RTM_VERSION || msg[3] != unix.RTM_IFINFO || len(msg) < ifMsghdrLen+2 {
			continue
		}
		addrsMask := binary.NativeEndian.Uint32(msg[4:8])
		index := int(binary.NativeEndian.Uint16(msg[12:14]))
		if index != ifi.Index || addrsMask&unix.RTA_IFP == 0 {
			continue
		}

		// RTA_IFP is the lowest bit set in an RTM_IFINFO message, so it
		// is the first sockaddr after the header.
		sa := msg[ifMsghdrLen:]
		saLen := int(sa[0])
		if sa[1] != unix.AF_LINK || saLen < 8 || saLen > len(sa) {
			break
		}

		sdl := make([]byte, max(saLen, sockaddrDlMinLen))
		copy(sdl, sa[:saLen])
		sdl[0] = byte(len(sdl))
		return sdl, nil
	}

	return nil, fmt.Errorf("%w: no link address for interface %s", errRouteSocketUnsupported, name)
}

// writeRouteMessage writes one routing message and returns the kernel's
// answer: nil, or the errno route(8) would have reported.
func writeRouteMessage(msgType, flags int, addrs [rtaxMax][]byte) error {
	msgLen := rtMsghdrLen
	var addrBits uint32
	for i, a := range addrs {
		if a != nil {
			msgLen += roundup4(len(a))
			addrBits |= 1 << uint(i)
		}
	}

	msg := make([]byte, msgLen)
	binary.NativeEndian.PutUint16(msg[0:2], uint16(msgLen)) // rtm_msglen
	msg[2] = unix.RTM_VERSION                               // rtm_version
	msg[3] = byte(msgType)                                  // rtm_type
	// rtm_index (4:6) stays 0: route(8) only sets it for -ifscope
	binary.NativeEndian.PutUint32(msg[8:12], uint32(flags))                  // rtm_flags
	binary.NativeEndian.PutUint32(msg[12:16], addrBits)                      // rtm_addrs
	binary.NativeEndian.PutUint32(msg[20:24], uint32(routeSocketSeq.Add(1))) // rtm_seq
	// rtm_pid is filled in by the kernel; rtm_errno, rtm_use, rtm_inits and
	// rtm_rmx stay zero as in route(8).

	off := rtMsghdrLen
	for _, a := range addrs {
		if a != nil {
			copy(msg[off:], a)
			off += roundup4(len(a))
		}
	}

	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return fmt.Errorf("%w: open routing socket: %v", errRouteSocketUnsupported, err)
	}
	defer unix.Close(fd)
	// We never read the socket, so don't let the kernel queue a copy of every
	// routing message on it.
	_ = unix.Shutdown(fd, unix.SHUT_RD)

	n, err := unix.Write(fd, msg)
	if err != nil {
		return err
	}
	if n != len(msg) {
		return fmt.Errorf("%w: short write to routing socket (%d of %d bytes)", errRouteSocketUnsupported, n, len(msg))
	}
	return nil
}

func roundup4(n int) int {
	if n == 0 {
		return 4
	}
	return (n + 3) &^ 3
}
