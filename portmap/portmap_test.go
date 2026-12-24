package portmap

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/huin/goupnp/soap"
)

var (
	loopback   = netip.MustParseAddr("127.0.0.1")
	routerAddr = netip.MustParseAddr("8.8.4.4")
)

// fakeRouter is a NAT-PMP server, and a PCP one if pcp is set.
type fakeRouter struct {
	pcp      bool
	external netip.Addr
	released chan string
}

func (r *fakeRouter) start(t *testing.T) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	r.released = make(chan string, 4)
	original := pmpServer
	pmpServer = func(netip.Addr) netip.AddrPort { return conn.LocalAddr().(*net.UDPAddr).AddrPort() }
	t.Cleanup(func() { pmpServer = original; conn.Close() })
	go func() {
		buf := make([]byte, 1100)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if resp := r.answer(buf[:n]); resp != nil {
				_, _ = conn.WriteToUDP(resp, addr)
			}
		}
	}()
}

func (r *fakeRouter) answer(req []byte) []byte {
	switch {
	case req[0] == pcpVersion && r.pcp:
		resp := slices.Clone(req)
		resp[1] |= pcpResponseBit
		if binary.BigEndian.Uint32(req[4:]) == 0 {
			r.released <- "PCP"
			return resp
		}
		binary.BigEndian.PutUint32(resp[4:], 3600)
		binary.BigEndian.PutUint16(resp[42:], 40000)
		external := r.external.As16()
		copy(resp[44:], external[:])
		return resp
	case req[0] == pcpVersion:
		return []byte{0, pcpResponseBit | req[1], 0, 1, 0, 0, 0, 0} // unsupported version
	case req[1] == pmpOpExternalAddress:
		external := r.external.As4()
		return append([]byte{0, pcpResponseBit, 0, 0, 0, 0, 0, 0}, external[:]...)
	default:
		resp := make([]byte, pmpMapLen)
		resp[1] = req[1] | pcpResponseBit
		copy(resp[8:10], req[4:6])
		if binary.BigEndian.Uint32(req[8:]) == 0 {
			r.released <- "NAT-PMP"
			return resp
		}
		copy(resp[10:12], req[6:8])
		binary.BigEndian.PutUint32(resp[12:], 1800)
		return resp
	}
}

func testMapper(onChange func(netip.AddrPort), protocols ...protocol) *Mapper {
	m := New(5000, onChange)
	m.route = func() (netip.Addr, netip.Addr, error) { return loopback, loopback, nil }
	m.protocols = append([]protocol{{"PCP", requestPCP}, {"NAT-PMP", requestNATPMP}}, protocols...)
	return m
}

func TestMapperMapsAndReleases(t *testing.T) {
	for _, tc := range []struct {
		name string
		pcp  bool
		want string
	}{{"PCP", true, "8.8.4.4:40000"}, {"NAT-PMP", false, "8.8.4.4:5000"}} {
		t.Run(tc.name, func(t *testing.T) {
			router := &fakeRouter{pcp: tc.pcp, external: routerAddr}
			router.start(t)
			changes := make(chan netip.AddrPort, 4)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan struct{})
			go func() {
				defer close(done)
				testMapper(func(a netip.AddrPort) { changes <- a }).Run(ctx)
			}()
			select {
			case got := <-changes:
				if got.String() != tc.want {
					t.Fatalf("mapped %v, want %s", got, tc.want)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no mapping reported")
			}
			cancel()
			<-done
			select {
			case protocol := <-router.released:
				if protocol != tc.name {
					t.Errorf("released with %s, want %s", protocol, tc.name)
				}
			default:
				t.Error("mapping was not released")
			}
		})
	}
}

func TestMapperRejectsPrivateExternalAddress(t *testing.T) {
	for _, external := range []string{"192.168.0.2", "100.64.1.1"} {
		router := &fakeRouter{external: netip.MustParseAddr(external)}
		router.start(t)
		_, err := testMapper(nil).request(context.Background(), loopback, loopback, nil)
		if !errors.Is(err, errNotPublic) {
			t.Errorf("external address %s: err = %v, want errNotPublic", external, err)
		}
		if len(router.released) == 0 {
			t.Errorf("external address %s: unusable mapping was not released", external)
		}
	}
}

func TestMapperSkipsPublicHosts(t *testing.T) {
	if _, err := testMapper(nil).request(context.Background(), loopback, routerAddr, nil); err == nil {
		t.Error("asked for a mapping though the host's address is public")
	}
}

// fakeUPnP is a router that already uses some ports, and may refuse leases.
type fakeUPnP struct {
	taken         []uint16
	permanentOnly bool
	mapped        map[uint16]uint32 // external port -> lease
}

func (f *fakeUPnP) AddPortMappingCtx(_ context.Context, _ string, external uint16, _ string, _ uint16, _ string, _ bool, _ string, lease uint32) error {
	code := 0
	if slices.Contains(f.taken, external) {
		code = upnpErrConflict
	} else if f.permanentOnly && lease != 0 {
		code = upnpErrPermanentOnly
	}
	if code != 0 {
		fault := &soap.SOAPFaultError{}
		fault.Detail.UPnPError.Errorcode = code
		return fault
	}
	f.mapped[external] = lease
	return nil
}

func (f *fakeUPnP) DeletePortMappingCtx(_ context.Context, _ string, external uint16, _ string) error {
	delete(f.mapped, external)
	return nil
}

func (f *fakeUPnP) GetExternalIPAddressCtx(context.Context) (string, error) {
	return routerAddr.String(), nil
}

func TestUPnPHandlesTakenPortAndPermanentLeases(t *testing.T) {
	router := &fakeUPnP{taken: []uint16{5000}, permanentOnly: true, mapped: map[uint16]uint32{}}
	granted, err := mapUPnP(context.Background(), router, target{local: loopback, port: 5000, external: 5000})
	if err != nil {
		t.Fatal(err)
	}
	port := granted.external.Port()
	if lease, ok := router.mapped[port]; !ok || lease != 0 || port == 5000 {
		t.Errorf("mapped %v, reported %v, want a free port with a permanent lease", router.mapped, granted.external)
	}
	if granted.lifetime <= 0 {
		t.Error("a permanent mapping is never checked again")
	}
	if _ = granted.release(context.Background()); len(router.mapped) != 0 {
		t.Errorf("still mapped after release: %v", router.mapped)
	}
}
