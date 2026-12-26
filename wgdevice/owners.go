package wgdevice

import (
	"net/netip"
	"sync"

	"github.com/gaissmai/bart"
)

// owners knows which peer an address belongs to, like WireGuard's allowed IPs.
type owners struct {
	mu    sync.RWMutex
	table bart.Table[owner]
}

type owner struct {
	key      string // the peer's public key, in hex
	exitNode bool
}

func (o *owners) set(prefix netip.Prefix, owner owner) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.table.Insert(prefix, owner)
}

// get returns the owner of exactly this prefix.
func (o *owners) get(prefix netip.Prefix) (owner, bool) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.table.Get(prefix)
}

// remove deletes the prefix, unless another peer has it by now.
func (o *owners) remove(prefix netip.Prefix, key string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if current, ok := o.table.Get(prefix); ok && current.key == key {
		o.table.Delete(prefix)
	}
}

// sideOf returns the tunnel a packet from WireGuard is for. When in doubt that is
// the clients' one, which only lets through what a client has access to.
func (o *owners) sideOf(packet []byte) sideID {
	source, ok := sourceOf(packet)
	if !ok {
		return clientSide
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if owner, ok := o.table.Lookup(source); ok && owner.exitNode {
		return mainSide
	}
	return clientSide
}
