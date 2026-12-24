package portmap

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// NAT-PMP (RFC 6886) and its successor PCP (RFC 6887) are both served by the
// router on this port.
const pmpPort = 5351

const (
	protocolUDP = 17

	pcpVersion     = 2
	pcpOpMap       = 1
	pcpResponseBit = 0x80
	pcpMapLen      = 60

	pmpOpExternalAddress = 0
	pmpOpMapUDP          = 1
	pmpAddressLen        = 12
	pmpMapLen            = 16
)

// pmpRetries are the waits for an answer before sending a request again.
var pmpRetries = []time.Duration{250 * time.Millisecond, 500 * time.Millisecond, time.Second}

// pmpServer returns the address of a gateway's NAT-PMP/PCP server, swappable in tests.
var pmpServer = func(gateway netip.Addr) netip.AddrPort { return netip.AddrPortFrom(gateway, pmpPort) }

// exchange sends request to the router until accept takes one of the answers.
func exchange(ctx context.Context, gateway netip.Addr, request []byte, accept func(response []byte) (done bool, err error)) error {
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(pmpServer(gateway)))
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	buf := make([]byte, 1100) // the largest PCP message
	for _, wait := range pmpRetries {
		deadline := time.Now().Add(wait)
		if err := conn.SetReadDeadline(deadline); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, err := conn.Write(request); err != nil {
			return fmt.Errorf("%w: %v", errUnsupported, err)
		}
		for {
			n, err := conn.Read(buf)
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					break
				}
				return fmt.Errorf("%w: %v", errUnsupported, err) // port unreachable
			}
			if done, err := accept(buf[:n]); done || err != nil {
				return err
			}
		}
	}
	return fmt.Errorf("%w: no answer", errUnsupported)
}

func pcpMapRequest(t target, lifetime time.Duration) []byte {
	req := make([]byte, pcpMapLen)
	req[0] = pcpVersion
	req[1] = pcpOpMap
	binary.BigEndian.PutUint32(req[4:], uint32(lifetime/time.Second))
	local := t.local.As16()
	copy(req[8:24], local[:])
	copy(req[24:36], t.nonce[:])
	req[36] = protocolUDP
	binary.BigEndian.PutUint16(req[40:], t.port)
	binary.BigEndian.PutUint16(req[42:], t.external)
	anyV4 := netip.IPv4Unspecified().As16()
	copy(req[44:60], anyV4[:])
	return req
}

func requestPCP(ctx context.Context, t target) (*mapping, error) {
	granted := &mapping{}
	err := exchange(ctx, t.gateway, pcpMapRequest(t, leaseDuration), func(resp []byte) (bool, error) {
		if len(resp) >= 2 && resp[0] != pcpVersion {
			return true, errUnsupported // a NAT-PMP only router
		}
		if len(resp) < 24 || resp[1] != pcpOpMap|pcpResponseBit {
			return false, nil
		}
		if code := resp[3]; code != 0 {
			return true, fmt.Errorf("router answered with error %d", code)
		}
		if len(resp) < pcpMapLen || !bytes.Equal(resp[24:36], t.nonce[:]) {
			return false, nil
		}
		addr := netip.AddrFrom16([16]byte(resp[44:60])).Unmap()
		granted.external = netip.AddrPortFrom(addr, binary.BigEndian.Uint16(resp[42:]))
		granted.lifetime = time.Duration(binary.BigEndian.Uint32(resp[4:])) * time.Second
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	granted.release = func(ctx context.Context) error {
		return exchange(ctx, t.gateway, pcpMapRequest(t, 0), func([]byte) (bool, error) { return true, nil })
	}
	return granted, nil
}

func pmpMapRequest(port, external uint16, lifetime time.Duration) []byte {
	req := make([]byte, 12)
	req[1] = pmpOpMapUDP
	binary.BigEndian.PutUint16(req[4:], port)
	binary.BigEndian.PutUint16(req[6:], external)
	binary.BigEndian.PutUint32(req[8:], uint32(lifetime/time.Second))
	return req
}

// acceptPMP accepts a successful NAT-PMP answer to op that is at least size long.
func acceptPMP(op byte, size int, read func(resp []byte)) func([]byte) (bool, error) {
	return func(resp []byte) (bool, error) {
		if len(resp) < 4 || resp[0] != 0 || resp[1] != op|pcpResponseBit {
			return false, nil
		}
		if code := binary.BigEndian.Uint16(resp[2:]); code != 0 {
			return true, fmt.Errorf("router answered with error %d", code)
		}
		if len(resp) < size {
			return false, nil
		}
		read(resp)
		return true, nil
	}
}

func requestNATPMP(ctx context.Context, t target) (*mapping, error) {
	var addr netip.Addr
	err := exchange(ctx, t.gateway, []byte{0, pmpOpExternalAddress}, acceptPMP(pmpOpExternalAddress, pmpAddressLen, func(resp []byte) {
		addr = netip.AddrFrom4([4]byte(resp[8:12]))
	}))
	if err != nil {
		return nil, err
	}

	granted := &mapping{}
	err = exchange(ctx, t.gateway, pmpMapRequest(t.port, t.external, leaseDuration), acceptPMP(pmpOpMapUDP, pmpMapLen, func(resp []byte) {
		granted.external = netip.AddrPortFrom(addr, binary.BigEndian.Uint16(resp[10:]))
		granted.lifetime = time.Duration(binary.BigEndian.Uint32(resp[12:])) * time.Second
	}))
	if err != nil {
		return nil, err
	}
	granted.release = func(ctx context.Context) error {
		return exchange(ctx, t.gateway, pmpMapRequest(t.port, 0, 0), func([]byte) (bool, error) { return true, nil })
	}
	return granted, nil
}
