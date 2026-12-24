package holepunch

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"time"

	"github.com/fosrl/newt/bind"
	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/util"
)

const (
	reflectAttempts = 3
	// reflectInterval is over gerbil's limit of two requests per second
	reflectInterval = 600 * time.Millisecond
	// reflectRequestLen is what requests are padded to. Gerbil's reply is
	// never longer than the request, and the longest is 17+8+47 bytes.
	reflectRequestLen = 96
	// maxReflectServers is how many exit node addresses are asked at once
	maxReflectServers = 4
)

// hostIPv6Source is util.IPv6Source, swappable in tests.
var hostIPv6Source = util.IPv6Source

// PublicIPv6Endpoint returns the public IPv6 ip:port that peers can reach the
// shared socket at, or false if there is none. Hole punches usually go over IPv4
// on a dual-stack host, so the endpoint Pangolin knows says nothing about IPv6.
//
// It first asks the exit nodes that have an IPv6 address which address they see
// the socket at. That proves IPv6 works and is also right behind a NAT66 (such
// as a Docker network with IPv6), where the host only knows its private address.
// An answer that isn't a public IPv6 address is ignored: a gerbil whose container
// has no IPv6 sees Docker's address in place of the sender's.
//
// If no exit node gives a usable answer, it falls back to the address the host
// sends IPv6 from. The shared bind's receive functions must be running.
func (m *Manager) PublicIPv6Endpoint(ctx context.Context) (netip.AddrPort, bool) {
	m.mu.Lock()
	disabled := m.disabled
	m.mu.Unlock()
	if disabled || m.sharedBind.IsClosed() || !m.sharedBind.SupportsIPv6() {
		return netip.AddrPort{}, false
	}

	if seen, ok := m.reflect(ctx, m.exitNodeIPv6Addrs()); ok {
		return seen, true
	}
	if src, ok := hostIPv6Source(); ok && util.IsPublicIPv6(src) {
		return netip.AddrPortFrom(src, m.sharedBind.GetPort()), true
	}
	return netip.AddrPort{}, false
}

// exitNodeIPv6Addrs returns the exit nodes' IPv6 hole punch addresses.
func (m *Manager) exitNodeIPv6Addrs() []netip.AddrPort {
	var servers []netip.AddrPort
	for _, node := range m.GetExitNodes() {
		if node.Hostname != "" {
			node.Endpoint = node.Hostname
		}
		addrs, err := m.resolveExitNodeAddrsCached(node)
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if addr.IP.To4() == nil {
				servers = append(servers, addr.AddrPort())
				break
			}
		}
		if len(servers) == maxReflectServers {
			break
		}
	}
	return servers
}

// reflect asks servers which address they see the shared socket at, and returns
// the first answer that is a public IPv6 address.
func (m *Manager) reflect(ctx context.Context, servers []netip.AddrPort) (netip.AddrPort, bool) {
	if len(servers) == 0 {
		return netip.AddrPort{}, false
	}
	// The bind has one callback, so only one reflection can wait on it
	m.reflectMu.Lock()
	defer m.reflectMu.Unlock()

	id := make([]byte, bind.MagicPacketDataLen)
	if _, err := rand.Read(id); err != nil {
		return netip.AddrPort{}, false
	}
	asked := make(map[netip.AddrPort]bool, len(servers))
	for _, server := range servers {
		asked[server] = true
	}
	answers := make(chan netip.AddrPort, 1)
	unusable := make(chan netip.AddrPort, len(servers)*reflectAttempts) // servers that gave no public IPv6 address
	m.sharedBind.SetReflectCallback(func(from netip.AddrPort, gotID []byte, seen string) {
		if !asked[from] || !bytes.Equal(gotID, id) {
			return
		}
		endpoint, err := netip.ParseAddrPort(seen)
		if err != nil || endpoint.Port() == 0 || !util.IsPublicIPv6(endpoint.Addr()) {
			logger.Debug("Ignoring address %q seen by exit node %s: not a public IPv6 address", seen, from)
			select {
			case unusable <- from:
			default:
			}
			return
		}
		select {
		case answers <- endpoint:
		default:
		}
	})
	defer m.sharedBind.SetReflectCallback(func(netip.AddrPort, []byte, string) {})

	asking := maps.Clone(asked)
	request := reflectRequest(id)
	timer := time.NewTimer(0)
	defer timer.Stop()
	for attempt := 0; attempt <= reflectAttempts; {
		select {
		case <-ctx.Done():
			return netip.AddrPort{}, false
		case endpoint := <-answers:
			return endpoint, true
		case server := <-unusable:
			if delete(asking, server); len(asking) == 0 {
				return netip.AddrPort{}, false
			}
		case <-timer.C:
			if attempt < reflectAttempts {
				for server := range asking {
					if _, err := m.sharedBind.WriteToUDP(request, net.UDPAddrFromAddrPort(server)); err != nil {
						logger.Debug("Failed to ask exit node %s for our IPv6 address: %v", server, err)
					}
				}
			}
			attempt++
			timer.Reset(reflectInterval)
		}
	}
	return netip.AddrPort{}, false
}

func reflectRequest(id []byte) []byte {
	encodedID, _ := json.Marshal(id)
	request := fmt.Appendf(nil, `%s"id":%s,"pad":"`, bind.ReflectRequest, encodedID)
	for len(request) < reflectRequestLen-2 {
		request = append(request, '0')
	}
	return append(request, `"}`...)
}
