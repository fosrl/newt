package wgdevice

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fosrl/newt/bind"
	"github.com/fosrl/newt/internal/relaytest"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	siteIP      = "100.89.0.2" // on the main tunnel
	exitNodeIP  = "100.89.0.1"
	siteClients = "100.90.0.1" // on the clients' tunnel
	clientIP    = "100.90.0.5"
)

// site is a device under test, with a channel in place of each interface.
type site struct {
	*Device
	pub     wgtypes.Key
	port    uint16
	socket  *bind.SharedBind
	main    *tuntest.ChannelTUN
	clients *tuntest.ChannelTUN
}

func newSite(t *testing.T) *site {
	t.Helper()
	key, _ := wgtypes.GeneratePrivateKey()
	udp, err := ListenUDP(0)
	if err != nil {
		t.Fatal(err)
	}
	socket, err := bind.New(udp)
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(key, socket, 1280, device.NewLogger(device.LogLevelError, ""))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	s := &site{Device: d, pub: key.PublicKey(), port: socket.GetPort(), socket: socket, main: tuntest.NewChannelTUN(), clients: tuntest.NewChannelTUN()}
	d.SetMainInterface(s.main.TUN())
	d.SetClientInterface(s.clients.TUN())
	return s
}

// remote is the exit node or a client.
type remote struct {
	*tuntest.ChannelTUN
	pub  string
	port int
}

// newRemote starts a peer that has everything in allowed behind the site.
func newRemote(t *testing.T, s *site, allowed string) *remote {
	t.Helper()
	key, _ := wgtypes.GeneratePrivateKey()
	r := &remote{ChannelTUN: tuntest.NewChannelTUN(), pub: key.PublicKey().String()}
	dev := device.NewDevice(r.TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=%s\nendpoint=127.0.0.1:%d", hex.EncodeToString(key[:]), hex.EncodeToString(s.pub[:]), allowed, s.port)); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	config, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(config, "\n") {
		_, _ = fmt.Sscanf(line, "listen_port=%d", &r.port)
	}
	return r
}

func (s *site) connect(t *testing.T, exitNode *remote, allowed ...string) {
	t.Helper()
	if err := s.SetExitNode(ExitNode{PublicKey: exitNode.pub, Endpoint: fmt.Sprintf("127.0.0.1:%d", exitNode.port), AllowedIPs: allowed}); err != nil {
		t.Fatal(err)
	}
	s.waitForHandshake(t, exitNode)
}

// waitForHandshake waits for the site to connect to a peer it has an endpoint for.
// If the peer started a handshake of its own at the same moment, neither would
// work, and the ones 5 seconds later might not either.
func (s *site) waitForHandshake(t *testing.T, r *remote) {
	t.Helper()
	key, _ := wgtypes.ParseKey(r.pub)
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		config, err := s.wg.IpcGet()
		if err != nil {
			t.Fatal(err)
		}
		_, peer, _ := strings.Cut(config, "public_key="+hex.EncodeToString(key[:]))
		peer, _, _ = strings.Cut(peer, "public_key=")
		if strings.Contains(peer, "last_handshake_time_sec=") && !strings.Contains(peer, "last_handshake_time_sec=0") {
			return
		}
	}
	t.Fatal("no handshake")
}

func packet(from, to string) []byte {
	return tuntest.Ping(netip.MustParseAddr(to), netip.MustParseAddr(from))
}

// arrives sends a packet and checks that it comes out at to.
func arrives(t *testing.T, what string, from *tuntest.ChannelTUN, p []byte, to *tuntest.ChannelTUN) {
	t.Helper()
	from.Outbound <- p
	select {
	case got := <-to.Inbound:
		if !slices.Equal(got, p) {
			t.Fatalf("%s: a different packet arrived", what)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("%s: nothing arrived", what)
	}
}

func nothingAt(t *testing.T, what string, tun *tuntest.ChannelTUN) {
	t.Helper()
	select {
	case <-tun.Inbound:
		t.Fatalf("%s: a packet arrived", what)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestTunnelsStayApart(t *testing.T) {
	s := newSite(t)
	exitNode, client := newRemote(t, s, "0.0.0.0/0"), newRemote(t, s, "0.0.0.0/0")
	s.connect(t, exitNode, exitNodeIP+"/32", "10.0.0.0/8")
	if err := s.AddClient(client.pub, []string{clientIP + "/32", "10.1.2.3/32"}, fmt.Sprintf("127.0.0.1:%d", client.port)); err != nil {
		t.Fatal(err)
	}
	s.waitForHandshake(t, client)

	arrives(t, "exit node to site", exitNode.ChannelTUN, packet(exitNodeIP, siteIP), s.main)
	arrives(t, "site to exit node", s.main, packet(siteIP, exitNodeIP), exitNode.ChannelTUN)
	arrives(t, "subnet behind the exit node", exitNode.ChannelTUN, packet("10.4.5.6", siteIP), s.main)
	arrives(t, "client to site", client.ChannelTUN, packet(clientIP, siteClients), s.clients)
	arrives(t, "site to client", s.clients, packet(siteClients, clientIP), client.ChannelTUN)

	// What listens on the main tunnel doesn't check clients' access
	arrives(t, "client to the site's address on the main tunnel", client.ChannelTUN, packet(clientIP, siteIP), s.clients)
	arrives(t, "client inside a subnet of the exit node", client.ChannelTUN, packet("10.1.2.3", siteIP), s.clients)
	client.Outbound <- packet(exitNodeIP, siteIP)
	nothingAt(t, "client with the exit node's address", s.main)

	traffic, err := s.ClientTraffic()
	if err != nil {
		t.Fatal(err)
	}
	if len(traffic) != 1 || traffic[client.pub].Received == 0 || traffic[client.pub].Sent == 0 {
		t.Errorf("traffic of the clients: %+v", traffic)
	}
}

func TestSharedInterface(t *testing.T) {
	s := newSite(t)
	shared := tuntest.NewChannelTUN()
	s.SetSharedInterface(shared.TUN())
	s.SetMainAddress(netip.MustParseAddr(siteIP))
	exitNode, client := newRemote(t, s, "0.0.0.0/0"), newRemote(t, s, "0.0.0.0/0")
	s.connect(t, exitNode, exitNodeIP+"/32")
	if err := s.AddClient(client.pub, []string{clientIP + "/32"}, fmt.Sprintf("127.0.0.1:%d", client.port)); err != nil {
		t.Fatal(err)
	}
	s.waitForHandshake(t, client)

	arrives(t, "exit node to site", exitNode.ChannelTUN, packet(exitNodeIP, siteIP), shared)
	arrives(t, "site to exit node", shared, packet(siteIP, exitNodeIP), exitNode.ChannelTUN)
	arrives(t, "client to site", client.ChannelTUN, packet(clientIP, siteClients), shared)
	arrives(t, "site to client", shared, packet(siteClients, clientIP), client.ChannelTUN)

	client.Outbound <- packet(clientIP, siteIP)
	nothingAt(t, "client to the site's address on the main tunnel", shared)

	// Reconnecting and new settings for the clients leave the interface alone
	s.RemoveExitNode()
	s.SetMainInterface(nil)
	s.SetClientInterface(nil)
	arrives(t, "client while disconnected from the exit node", client.ChannelTUN, packet(clientIP, siteClients), shared)
}

func TestExitNodeAndClientsChangeSeparately(t *testing.T) {
	s := newSite(t)
	exitNode, client := newRemote(t, s, "0.0.0.0/0"), newRemote(t, s, "0.0.0.0/0")
	s.connect(t, exitNode, exitNodeIP+"/32")
	arrives(t, "exit node", exitNode.ChannelTUN, packet(exitNodeIP, siteIP), s.main)

	if err := s.AddClient(exitNode.pub, nil, ""); err == nil {
		t.Error("a client took the exit node's key")
	}
	if err := s.AddClient(client.pub, []string{clientIP + "/32"}, ""); err != nil {
		t.Fatal(err)
	}
	arrives(t, "client", client.ChannelTUN, packet(clientIP, siteClients), s.clients)

	// The same exit node again, with new interfaces, like after a reconnect
	s.RemoveExitNode()
	s.main = tuntest.NewChannelTUN()
	s.SetMainInterface(s.main.TUN())
	arrives(t, "client without an exit node", client.ChannelTUN, packet(clientIP, siteClients), s.clients)
	s.connect(t, exitNode, exitNodeIP+"/32")
	arrives(t, "exit node after reconnecting", s.main, packet(siteIP, exitNodeIP), exitNode.ChannelTUN)

	// Clearing the clients leaves the exit node alone
	for _, key := range s.Clients() {
		if err := s.RemoveClient(key); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.Clients()) != 0 {
		t.Error("clients left")
	}
	s.SetClientInterface(nil)
	arrives(t, "exit node without clients", exitNode.ChannelTUN, packet(exitNodeIP, siteIP), s.main)
}

func TestSharedPrefixes(t *testing.T) {
	s := newSite(t)
	exitNode, client := newRemote(t, s, "0.0.0.0/0"), newRemote(t, s, "0.0.0.0/0")
	s.connect(t, exitNode, exitNodeIP+"/32")
	if err := s.AddClient(client.pub, []string{"10.7.0.1/32"}, ""); err != nil {
		t.Fatal(err)
	}
	arrives(t, "client", client.ChannelTUN, packet("10.7.0.1", siteClients), s.clients)

	// The exit node gets the same address, and gives it back
	if err := s.SetExitNodeAllowedIPs([]string{exitNodeIP + "/32", "10.7.0.1/32"}); err != nil {
		t.Fatal(err)
	}
	client.Outbound <- packet("10.7.0.1", siteClients)
	nothingAt(t, "client lost its address (main)", s.main)
	nothingAt(t, "client lost its address (clients)", s.clients)
	arrives(t, "exit node has it", exitNode.ChannelTUN, packet("10.7.0.1", siteIP), s.main)
	if err := s.SetExitNodeAllowedIPs([]string{exitNodeIP + "/32"}); err != nil {
		t.Fatal(err)
	}
	arrives(t, "client has it back", client.ChannelTUN, packet("10.7.0.1", siteClients), s.clients)

	// Replacing a client's addresses
	if err := s.UpdateClient(client.pub, []string{"10.7.0.2/32"}, nil); err != nil {
		t.Fatal(err)
	}
	client.Outbound <- packet("10.7.0.1", siteClients)
	nothingAt(t, "old address", s.clients)
	arrives(t, "new address", client.ChannelTUN, packet("10.7.0.2", siteClients), s.clients)

	if err := s.SetExitNodeAllowedIPs([]string{exitNodeIP + "/32", "nonsense"}); err == nil {
		t.Error("no error for an invalid prefix")
	}
	arrives(t, "the valid ones still count", exitNode.ChannelTUN, packet(exitNodeIP, siteIP), s.main)
}

// Only the exit node's packets go over TCP when UDP to it is blocked.
func TestExitNodeOverTCP(t *testing.T) {
	s := newSite(t)
	exitNode, client := newRemote(t, s, "0.0.0.0/0"), newRemote(t, s, "0.0.0.0/0")

	// Nobody reads this socket, like a firewall that drops everything
	blocked, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer blocked.Close()

	var once sync.Once
	var toNode *net.UDPConn
	dialer, _ := relaytest.Start(t, func(_ string, packet []byte, send func([]byte)) {
		once.Do(func() {
			toNode, _ = net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: exitNode.port})
			t.Cleanup(func() { toNode.Close() })
			go func() {
				buf := make([]byte, 1500)
				for {
					n, err := toNode.Read(buf)
					if err != nil {
						return
					}
					send(buf[:n])
				}
			}()
		})
		_, _ = toNode.Write(packet)
	})
	if err := s.SetExitNode(ExitNode{
		PublicKey:  exitNode.pub,
		Endpoint:   blocked.LocalAddr().String(),
		AllowedIPs: []string{exitNodeIP + "/32"},
		TCP:        &dialer,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddClient(client.pub, []string{clientIP + "/32"}, fmt.Sprintf("127.0.0.1:%d", client.port)); err != nil {
		t.Fatal(err)
	}
	s.waitForHandshake(t, client)
	arrives(t, "site to exit node", s.main, packet(siteIP, exitNodeIP), exitNode.ChannelTUN)
	arrives(t, "exit node to site", exitNode.ChannelTUN, packet(exitNodeIP, siteIP), s.main)
	arrives(t, "site to client", s.clients, packet(siteClients, clientIP), client.ChannelTUN)
	if got := s.RemoveExitNode(); got != netip.MustParseAddr("127.0.0.1") {
		t.Errorf("the exit node was reached over UDP: %v", got)
	}
	arrives(t, "client to site, TCP connection closed", client.ChannelTUN, packet(clientIP, siteClients), s.clients)
}

// Closing the device must release the port, for a restart within the process.
func TestCloseReleasesSocket(t *testing.T) {
	s := newSite(t)
	s.Close()
	if !s.socket.IsClosed() {
		t.Fatal("the socket is still open")
	}
	udp, err := ListenUDP(s.port)
	if err != nil {
		t.Fatal(err)
	}
	udp.Close()
	if err := s.AddClient(newRemote(t, s, "0.0.0.0/0").pub, nil, ""); err == nil {
		t.Error("no error after Close")
	}
}
