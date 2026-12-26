package wgdevice

import (
	"errors"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/fosrl/newt/logger"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	batchSize = conn.IdealBatchSize
	// readOffset leaves room for the headers some TUN drivers put in front.
	readOffset = 16
)

// mux is the TUN device WireGuard sees. Behind it are the two tunnels, which can
// be replaced while WireGuard keeps running.
type mux struct {
	mtu    int
	owners *owners
	sides  [2]side
	// shared takes the place of both sides while something is attached to it
	shared    side
	mainAddr  atomic.Pointer[netip.Addr] // see Device.SetMainAddress
	batches   chan *batch                // read from the tunnels, on their way to WireGuard
	pending   *batch                     // what the last Read had no room for
	events    chan tun.Event
	closed    chan struct{}
	closeOnce sync.Once
}

// side is one of the two tunnels.
type side struct {
	mu      sync.Mutex // held while replacing current
	current atomic.Pointer[attached]
}

// attached is the TUN device of a side.
type attached struct {
	tun.Device
	detached chan struct{}
	stopped  chan struct{} // closed when the pump has returned
}

// batch is what one Read from a tunnel returned.
type batch struct {
	bufs  [][]byte
	sizes []int
	n     int // packets in bufs
	next  int // the first one WireGuard doesn't have yet
	done  chan struct{}
}

func newMux(mtu int, owners *owners) *mux {
	return &mux{
		mtu:     mtu,
		owners:  owners,
		batches: make(chan *batch),
		events:  make(chan tun.Event),
		closed:  make(chan struct{}),
	}
}

// attach puts dev on a side in place of what is there, which gets closed. The
// mux closes dev later. With nil the side stays empty and drops its packets.
func (m *mux) attach(s *side, dev tun.Device) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.current.Swap(nil); old != nil {
		close(old.detached)
		_ = old.Close()
		<-old.stopped
	}
	if dev == nil {
		return
	}
	select {
	case <-m.closed:
		_ = dev.Close()
		return
	default:
	}
	a := &attached{Device: dev, detached: make(chan struct{}), stopped: make(chan struct{})}
	// A tunnel's interface going up or down doesn't concern the other one, so
	// WireGuard doesn't get to know.
	go func() {
		for range dev.Events() {
		}
	}()
	go m.pump(a, m.bufferSize(dev))
	s.current.Store(a)
}

// bufferSize returns how large a packet from dev can be. Users can raise the MTU
// of a real interface, a netstack sticks to ours.
func (m *mux) bufferSize(dev tun.Device) int {
	if dev.File() == nil {
		return m.mtu
	}
	return 65535
}

// pump reads from a tunnel until it is closed.
func (m *mux) pump(a *attached, bufferSize int) {
	defer close(a.stopped)
	b := &batch{
		bufs:  make([][]byte, max(a.BatchSize(), 1)),
		sizes: make([]int, max(a.BatchSize(), 1)),
		done:  make(chan struct{}, 1),
	}
	for i := range b.bufs {
		b.bufs[i] = make([]byte, readOffset+bufferSize)
	}
	for {
		n, err := a.Read(b.bufs, b.sizes, readOffset)
		if n > 0 {
			b.n, b.next = n, 0
			select {
			case m.batches <- b:
			case <-a.detached:
				return
			case <-m.closed:
				return
			}
			select {
			case <-b.done:
			case <-a.detached:
				return
			case <-m.closed:
				return
			}
		}
		if err == nil || errors.Is(err, tun.ErrTooManySegments) {
			continue
		}
		select {
		case <-a.detached:
		default:
			logger.Error("Reading from the tunnel interface failed: %v", err)
		}
		return
	}
}

// Read implements tun.Device.
func (m *mux) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n := 0
	for n < len(bufs) {
		if m.pending == nil {
			if n > 0 {
				select {
				case m.pending = <-m.batches:
				default:
					return n, nil
				}
			} else {
				select {
				case m.pending = <-m.batches:
				case <-m.closed:
					return 0, os.ErrClosed
				}
			}
		}
		b := m.pending
		for ; b.next < b.n && n < len(bufs); b.next++ {
			packet := b.bufs[b.next][readOffset:][:b.sizes[b.next]]
			if len(packet) == 0 || len(packet) > len(bufs[n])-offset {
				continue
			}
			sizes[n] = copy(bufs[n][offset:], packet)
			n++
		}
		if b.next == b.n {
			m.pending = nil
			b.done <- struct{}{}
		}
	}
	return n, nil
}

// Write implements tun.Device. WireGuard has checked that the source address of
// each packet belongs to the peer it came from, so that address tells whether
// the exit node or a client sent it.
func (m *mux) Write(bufs [][]byte, offset int) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	first := m.owners.sideOf(bufs[0][offset:])
	same := 1
	for same < len(bufs) && m.owners.sideOf(bufs[same][offset:]) == first {
		same++
	}
	if same == len(bufs) {
		return len(bufs), m.write(first, bufs, offset)
	}
	// Only one peer's packets arrive in a batch, so this is rare
	var split [2][][]byte
	for _, buf := range bufs {
		s := m.owners.sideOf(buf[offset:])
		split[s] = append(split[s], buf)
	}
	return len(bufs), errors.Join(m.write(mainSide, split[mainSide], offset), m.write(clientSide, split[clientSide], offset))
}

func (m *mux) write(which sideID, bufs [][]byte, offset int) error {
	a := m.shared.current.Load()
	if a == nil {
		a = m.sides[which].current.Load()
	} else if which == clientSide {
		bufs = m.withoutMainAddr(bufs, offset)
	}
	if a == nil || len(bufs) == 0 {
		return nil
	}
	_, err := a.Write(bufs, offset)
	select {
	case <-a.detached:
		return nil
	default:
		return err
	}
}

// withoutMainAddr leaves out the packets to the site's address on the main tunnel.
func (m *mux) withoutMainAddr(bufs [][]byte, offset int) [][]byte {
	addr := m.mainAddr.Load()
	if addr == nil {
		return bufs
	}
	forbidden := func(buf []byte) bool {
		to, ok := destinationOf(buf[offset:])
		return ok && to == *addr
	}
	if !slices.ContainsFunc(bufs, forbidden) {
		return bufs
	}
	// WireGuard still owns bufs
	return slices.DeleteFunc(slices.Clone(bufs), forbidden)
}

// Close implements tun.Device.
func (m *mux) Close() error {
	m.closeOnce.Do(func() {
		close(m.closed)
		m.attach(&m.sides[mainSide], nil)
		m.attach(&m.sides[clientSide], nil)
		m.attach(&m.shared, nil)
		close(m.events)
	})
	return nil
}

// File implements tun.Device.
func (m *mux) File() *os.File { return nil }

// MTU implements tun.Device.
func (m *mux) MTU() (int, error) { return m.mtu, nil }

// Name implements tun.Device.
func (m *mux) Name() (string, error) { return "newt", nil }

// Events implements tun.Device.
func (m *mux) Events() <-chan tun.Event { return m.events }

// BatchSize implements tun.Device.
func (m *mux) BatchSize() int { return batchSize }

// sideID says which tunnel a packet belongs to.
type sideID int

const (
	clientSide sideID = iota
	mainSide
)

// sourceOf returns the source address of an IP packet.
func sourceOf(packet []byte) (netip.Addr, bool) {
	switch {
	case len(packet) >= 20 && packet[0]>>4 == 4:
		return netip.AddrFrom4([4]byte(packet[12:16])), true
	case len(packet) >= 40 && packet[0]>>4 == 6:
		return netip.AddrFrom16([16]byte(packet[8:24])), true
	}
	return netip.Addr{}, false
}

// destinationOf returns the destination address of an IP packet.
func destinationOf(packet []byte) (netip.Addr, bool) {
	switch {
	case len(packet) >= 20 && packet[0]>>4 == 4:
		return netip.AddrFrom4([4]byte(packet[16:20])), true
	case len(packet) >= 40 && packet[0]>>4 == 6:
		return netip.AddrFrom16([16]byte(packet[24:40])), true
	}
	return netip.Addr{}, false
}
