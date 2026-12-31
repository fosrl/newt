package netstack2

import (
	"sync"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

const (
	// outboundQueueSize is how many packets can wait for WireGuard to read them,
	// except for TCP.
	outboundQueueSize = 1024
	// tcpQueueSize is the same for TCP, which waits for room instead of losing
	// packets. It is short on purpose: with a longer queue TCP sends its window in
	// bursts that overflow the queues on the way, and a single stream on a 300
	// Mbit/s link with 30 ms round trip time gets a third less.
	tcpQueueSize = 4
	// tunBatchSize is how many packets Read returns at most. The more packets
	// WireGuard gets at once, the more it encrypts and sends in one go.
	tunBatchSize = 128
)

// outboundPacket is a packet on its way from a netstack to WireGuard.
type outboundPacket struct {
	pkt *stack.PacketBuffer // nil if raw is set
	raw []byte
	// proxied packets come from the proxy's stack and need its reverse NAT
	proxied bool
}

// outboundQueue holds what the stacks of a netTun send until Read picks it up.
type outboundQueue struct {
	packets   chan outboundPacket
	tcp       chan outboundPacket
	closed    chan struct{}
	closeOnce sync.Once
}

func newOutboundQueue() *outboundQueue {
	return &outboundQueue{
		packets: make(chan outboundPacket, outboundQueueSize),
		tcp:     make(chan outboundPacket, tcpQueueSize),
		closed:  make(chan struct{}),
	}
}

// push queues p and reports whether it was taken. It drops p if the queue is
// full.
func (q *outboundQueue) push(p outboundPacket) bool {
	select {
	case <-q.closed:
		return false
	default:
	}
	select {
	case q.packets <- p:
		return true
	default:
		return false
	}
}

// pushTCP queues p, waiting for room until the queue is closed.
func (q *outboundQueue) pushTCP(p outboundPacket) bool {
	select {
	case <-q.closed:
		return false
	default:
	}
	select {
	case q.tcp <- p:
		return true
	case <-q.closed:
		return false
	}
}

// next returns the next packet. If there is none it waits for one, or returns
// false right away without wait. It also returns false once the queue is closed.
func (q *outboundQueue) next(wait bool) (outboundPacket, bool) {
	if !wait {
		select {
		case p := <-q.packets:
			return p, true
		case p := <-q.tcp:
			return p, true
		default:
			return outboundPacket{}, false
		}
	}
	select {
	case p := <-q.packets:
		return p, true
	case p := <-q.tcp:
		return p, true
	case <-q.closed:
		return outboundPacket{}, false
	}
}

// close drops what is queued and everything pushed from now on.
func (q *outboundQueue) close() {
	q.closeOnce.Do(func() { close(q.closed) })
	for {
		p, ok := q.next(false)
		if !ok {
			return
		}
		if p.pkt != nil {
			p.pkt.DecRef()
		}
	}
}

// outboundEndpoint is the link endpoint of a stack that sends to an
// outboundQueue. The channel endpoint only delivers inbound packets.
//
// It must not offer segmentation offload. With that, gVisor's TCP fills the
// peer's window to the last byte, and a gVisor on the other end, which rounds its
// window down, refuses the last few bytes and every ACK sent after them. When
// both directions are full, the connection hangs for good.
type outboundEndpoint struct {
	*channel.Endpoint
	queue   *outboundQueue
	proxied bool
}

func newOutboundEndpoint(queue *outboundQueue, mtu uint32, proxied bool) *outboundEndpoint {
	return &outboundEndpoint{Endpoint: channel.New(0, mtu, ""), queue: queue, proxied: proxied}
}

// WritePackets implements stack.LinkEndpoint. TCP waits for room in the queue,
// since a packet dropped here would look like congestion to it. Everything else
// is dropped when the queue is full.
func (e *outboundEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	for i, pkt := range pkts.AsSlice() {
		push := e.queue.push
		if pkt.TransportProtocolNumber == tcp.ProtocolNumber {
			push = e.queue.pushTCP
		}
		clone := pkt.Clone()
		if !push(outboundPacket{pkt: clone, proxied: e.proxied}) {
			clone.DecRef()
			return i, &tcpip.ErrNoBufferSpace{}
		}
	}
	return pkts.Len(), nil
}
