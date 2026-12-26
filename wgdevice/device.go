// Package wgdevice runs the site's WireGuard device. It has one UDP socket and one
// key for both the tunnel to the exit node and the ones to clients, but keeps the
// two apart: each has an interface of its own. See docs/wireguard-device.md.
package wgdevice

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/fosrl/newt/bind"
	newtDevice "github.com/fosrl/newt/device"
	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/tcprelay"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	exitNodeKeepalive = 5  // seconds
	clientKeepalive   = 25 // seconds

	noEndpoint = "0.0.0.0:0"
)

var errClosed = errors.New("the WireGuard device is closed")

// Device is a WireGuard device with the exit node and the clients as its peers.
type Device struct {
	wg     *device.Device
	bind   *bind.FallbackBind
	mux    *mux
	owners *owners

	mu       sync.Mutex // held while changing peers
	closed   bool
	exitNode *peer
	clients  map[wgtypes.Key]*peer
}

type peer struct {
	key        wgtypes.Key
	allowedIPs []netip.Prefix
}

func (p *peer) hexKey() string { return hex.EncodeToString(p.key[:]) }

// Traffic is how many bytes were exchanged with a peer.
type Traffic struct {
	Received, Sent int64
}

// New starts a device that sends and receives on shared. It takes over a reference
// to shared, which Close releases.
func New(key wgtypes.Key, shared *bind.SharedBind, mtu int, log *device.Logger) (*Device, error) {
	d := &Device{
		bind:    bind.NewFallbackBind(shared),
		owners:  &owners{},
		clients: make(map[wgtypes.Key]*peer),
	}
	d.mux = newMux(mtu, d.owners)
	d.wg = device.NewDevice(d.mux, d.bind, withoutMissingEndpoints(log))
	if err := d.wg.IpcSet("private_key=" + hex.EncodeToString(key[:])); err != nil {
		d.Close()
		return nil, fmt.Errorf("failed to set the private key: %w", err)
	}
	if err := d.wg.Up(); err != nil {
		d.Close()
		return nil, fmt.Errorf("failed to bring up the WireGuard device: %w", err)
	}
	return d, nil
}

// withoutMissingEndpoints leaves out an error that WireGuard would log every 5
// seconds for each client that is offline or hasn't connected yet.
func withoutMissingEndpoints(log *device.Logger) *device.Logger {
	return &device.Logger{Verbosef: log.Verbosef, Errorf: func(format string, args ...any) {
		message := fmt.Sprintf(format, args...)
		// UpdateClient sets 0.0.0.0:0 to take away an endpoint
		if !strings.Contains(message, "no known endpoint for peer") && !strings.Contains(message, "->"+noEndpoint) {
			log.Errorf(format, args...)
		}
	}}
}

// Close stops the device, and closes both interfaces and the socket.
func (d *Device) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	d.closed = true
	d.bind.Stop()
	d.wg.Close()
}

// SetMainInterface makes dev the interface of the tunnel to the exit node, and
// SetClientInterface that of the clients' tunnels. The interface that was there
// before is closed. nil only closes that one.
func (d *Device) SetMainInterface(dev tun.Device) { d.mux.attach(&d.mux.sides[mainSide], dev) }

// SetClientInterface is described at SetMainInterface.
func (d *Device) SetClientInterface(dev tun.Device) { d.mux.attach(&d.mux.sides[clientSide], dev) }

// SetSharedInterface makes dev the interface of both, in place of the other two.
// It is a real one, and what comes from clients is up to the host's firewall and
// routing, except that they can't reach the address given to SetMainAddress.
func (d *Device) SetSharedInterface(dev tun.Device) { d.mux.attach(&d.mux.shared, dev) }

// SetMainAddress sets the site's address on the main tunnel. Set it before
// anything listens there.
func (d *Device) SetMainAddress(addr netip.Addr) { d.mux.mainAddr.Store(&addr) }

// ExitNode is how to reach an exit node.
type ExitNode struct {
	PublicKey  string
	Endpoint   string // ip:port
	AllowedIPs []string
	// TCP connects to the exit node over TCP when the network blocks UDP. Nil
	// to only use UDP.
	TCP *tcprelay.Dialer
	// UDPBlocked skips trying UDP first.
	UDPBlocked bool
}

// SetExitNode connects to an exit node, in place of the one before. If it is the
// same one, a new session is started: the exit node may have lost the old one.
func (d *Device) SetExitNode(node ExitNode) error {
	key, err := wgtypes.ParseKey(node.PublicKey)
	if err != nil {
		return fmt.Errorf("invalid public key: %w", err)
	}
	d.RemoveExitNode()

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errClosed
	}
	if _, ok := d.clients[key]; ok {
		return errors.New("a client has the same public key")
	}
	// Before the peer, which sends its first handshake right away
	if node.TCP != nil {
		if err := d.startTCPFallback(key, node); err != nil {
			logger.Warn("Not falling back to TCP for the main tunnel: %v", err)
		}
	}
	d.exitNode = &peer{key: key}
	settings := fmt.Sprintf("endpoint=%s\npersistent_keepalive_interval=%d", node.Endpoint, exitNodeKeepalive)
	return errors.Join(d.configure(d.exitNode, settings), d.setExitNodeAllowedIPs(node.AllowedIPs))
}

func (d *Device) startTCPFallback(key wgtypes.Key, node ExitNode) error {
	server, err := netip.ParseAddrPort(node.Endpoint)
	if err != nil {
		return err
	}
	return d.bind.Start(server, func() {
		if peer := d.wg.LookupPeer(device.NoisePublicKey(key)); peer != nil {
			_ = peer.SendHandshakeInitiation(false)
		}
	}, *node.TCP, node.UDPBlocked)
}

// SetExitNodeAllowedIPs replaces the addresses reached through the exit node.
func (d *Device) SetExitNodeAllowedIPs(allowedIPs []string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errClosed
	}
	if d.exitNode == nil {
		return errors.New("not connected to an exit node")
	}
	return d.setExitNodeAllowedIPs(allowedIPs)
}

func (d *Device) setExitNodeAllowedIPs(allowedIPs []string) error {
	prefixes, err := parsePrefixes(allowedIPs)
	errs := []error{err}
	n := d.exitNode
	for _, prefix := range prefixes {
		if slices.Contains(n.allowedIPs, prefix) {
			continue
		}
		if current, ok := d.owners.get(prefix); ok && !current.exitNode {
			logger.Warn("%s belongs to both a client and the exit node, the client can't use it", prefix)
		}
		// WireGuard goes first: until the table has the prefix too, the packets
		// go to the clients' side. The other way around, a client that has it
		// now would get into the main tunnel.
		if err := d.configure(n, "allowed_ip="+prefix.String()); err != nil {
			errs = append(errs, err)
			continue
		}
		d.owners.set(prefix, owner{key: n.hexKey(), exitNode: true})
	}
	for _, prefix := range n.allowedIPs {
		if !slices.Contains(prefixes, prefix) {
			errs = append(errs, d.releaseExitNodePrefix(prefix))
		}
	}
	n.allowedIPs = prefixes
	return errors.Join(errs...)
}

// releaseExitNodePrefix takes a prefix from the exit node. A client that should
// have had it gets it back.
func (d *Device) releaseExitNodePrefix(prefix netip.Prefix) error {
	d.owners.remove(prefix, d.exitNode.hexKey())
	err := d.configure(d.exitNode, "allowed_ip=-"+prefix.String())
	for _, client := range d.clients {
		if slices.Contains(client.allowedIPs, prefix) {
			return errors.Join(err, d.giveClientPrefix(client, prefix))
		}
	}
	return err
}

// RemoveExitNode disconnects from the exit node. If the tunnel went over TCP it
// returns the exit node's address, otherwise an invalid one.
func (d *Device) RemoveExitNode() (udpBlocked netip.Addr) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.exitNode == nil {
		return netip.Addr{}
	}
	udpBlocked = d.bind.BlockedServer()
	d.bind.Stop()
	for _, prefix := range d.exitNode.allowedIPs {
		if err := d.releaseExitNodePrefix(prefix); err != nil {
			logger.Warn("Failed to take %s from the exit node: %v", prefix, err)
		}
	}
	if err := d.configure(d.exitNode, "remove=true"); err != nil {
		logger.Warn("Failed to remove the exit node from WireGuard: %v", err)
	}
	d.exitNode = nil
	return udpBlocked
}

// AddClient adds a client, or adds to what it has if it is there already. endpoint
// can be empty.
func (d *Device) AddClient(publicKey string, allowedIPs []string, endpoint string) error {
	key, err := wgtypes.ParseKey(publicKey)
	if err != nil {
		return fmt.Errorf("invalid public key: %w", err)
	}
	prefixes, err := parsePrefixes(allowedIPs)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errClosed
	}
	if d.exitNode != nil && d.exitNode.key == key {
		return errors.New("the exit node has the same public key")
	}
	client := d.clients[key]
	if client == nil {
		client = &peer{key: key}
	}
	if err := d.configure(client, clientSettings(endpoint)); err != nil {
		return err
	}
	d.clients[key] = client
	return d.addClientPrefixes(client, prefixes)
}

// UpdateClient changes a client. nil leaves its allowed IPs or endpoint as they are.
func (d *Device) UpdateClient(publicKey string, allowedIPs []string, endpoint *string) error {
	key, err := wgtypes.ParseKey(publicKey)
	if err != nil {
		return fmt.Errorf("invalid public key: %w", err)
	}
	prefixes, err := parsePrefixes(allowedIPs)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errClosed
	}
	client := d.clients[key]
	if client == nil {
		return errors.New("no such client")
	}
	settings := clientSettings("")
	if endpoint != nil && *endpoint == "" {
		settings = clientSettings(noEndpoint)
	} else if endpoint != nil {
		settings = clientSettings(*endpoint)
	}
	if err := d.configure(client, settings); err != nil {
		return err
	}
	if allowedIPs == nil {
		return nil
	}
	for _, prefix := range slices.Clone(client.allowedIPs) {
		if !slices.Contains(prefixes, prefix) {
			d.takeClientPrefix(client, prefix)
		}
	}
	return d.addClientPrefixes(client, prefixes)
}

func clientSettings(endpoint string) string {
	settings := fmt.Sprintf("persistent_keepalive_interval=%d", clientKeepalive)
	if endpoint != "" {
		settings = "endpoint=" + endpoint + "\n" + settings
	}
	return settings
}

func (d *Device) addClientPrefixes(client *peer, prefixes []netip.Prefix) error {
	var errs []error
	for _, prefix := range prefixes {
		if !slices.Contains(client.allowedIPs, prefix) {
			client.allowedIPs = append(client.allowedIPs, prefix)
		}
		errs = append(errs, d.giveClientPrefix(client, prefix))
	}
	return errors.Join(errs...)
}

// giveClientPrefix lets a client use a prefix, unless it is the exit node's.
func (d *Device) giveClientPrefix(client *peer, prefix netip.Prefix) error {
	if current, ok := d.owners.get(prefix); ok && current.exitNode {
		logger.Warn("%s belongs to both a client and the exit node, the client can't use it", prefix)
		return nil
	}
	// The table goes first, so that the client's packets never count as the exit
	// node's if that has a larger prefix around this one.
	d.owners.set(prefix, owner{key: client.hexKey()})
	return d.configure(client, "allowed_ip="+prefix.String())
}

func (d *Device) takeClientPrefix(client *peer, prefix netip.Prefix) {
	if err := d.configure(client, "allowed_ip=-"+prefix.String()); err != nil {
		logger.Warn("Failed to take %s from a client: %v", prefix, err)
	}
	d.owners.remove(prefix, client.hexKey())
	client.allowedIPs = slices.DeleteFunc(client.allowedIPs, func(p netip.Prefix) bool { return p == prefix })
}

// RemoveClient removes a client.
func (d *Device) RemoveClient(publicKey string) error {
	key, err := wgtypes.ParseKey(publicKey)
	if err != nil {
		return fmt.Errorf("invalid public key: %w", err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errClosed
	}
	client := d.clients[key]
	if client == nil {
		return nil
	}
	if err := d.configure(client, "remove=true"); err != nil {
		return err
	}
	for _, prefix := range client.allowedIPs {
		d.owners.remove(prefix, client.hexKey())
	}
	delete(d.clients, key)
	return nil
}

// Clients returns the public keys of all clients.
func (d *Device) Clients() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	keys := make([]string, 0, len(d.clients))
	for key := range d.clients {
		keys = append(keys, key.String())
	}
	return keys
}

// ClientTraffic returns the traffic of each client by its public key.
func (d *Device) ClientTraffic() (map[string]Traffic, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, errClosed
	}
	config, err := d.wg.IpcGet()
	if err != nil {
		return nil, err
	}
	traffic := make(map[string]Traffic, len(d.clients))
	var current string // empty while reading about the exit node
	for line := range strings.Lines(config) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		if name == "public_key" {
			current = ""
			var key wgtypes.Key
			if _, err := hex.Decode(key[:], []byte(value)); err == nil && d.clients[key] != nil {
				current = key.String()
				traffic[current] = Traffic{}
			}
			continue
		}
		if current == "" {
			continue
		}
		t := traffic[current]
		switch name {
		case "rx_bytes":
			t.Received, _ = strconv.ParseInt(value, 10, 64)
		case "tx_bytes":
			t.Sent, _ = strconv.ParseInt(value, 10, 64)
		}
		traffic[current] = t
	}
	return traffic, nil
}

// ServeUAPI lets tools such as wg look at the device under the name of an
// interface, until the returned Closer is closed.
func (d *Device) ServeUAPI(interfaceName string) (io.Closer, error) {
	file, err := newtDevice.UapiOpen(interfaceName)
	if err != nil {
		return nil, err
	}
	listener, err := newtDevice.UapiListen(interfaceName, file)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go d.wg.IpcHandle(conn)
		}
	}()
	return listener, nil
}

// configure changes the settings of one peer.
func (d *Device) configure(p *peer, settings string) error {
	return d.wg.IpcSet("public_key=" + p.hexKey() + "\n" + settings)
}

// parsePrefixes returns the valid prefixes, and an error naming the others.
func parsePrefixes(list []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(list))
	var errs []error
	for _, s := range list {
		prefix, err := netip.ParsePrefix(s)
		if err != nil {
			errs = append(errs, fmt.Errorf("invalid allowed IP: %w", err))
			continue
		}
		if prefix = prefix.Masked(); !slices.Contains(prefixes, prefix) {
			prefixes = append(prefixes, prefix)
		}
	}
	return prefixes, errors.Join(errs...)
}
