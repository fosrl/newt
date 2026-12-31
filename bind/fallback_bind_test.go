package bind

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fosrl/newt/internal/relaytest"
	"github.com/fosrl/newt/tcprelay"
	wgConn "golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Shorter waits, for every test in the package.
func init() {
	handshakeWait = time.Second
	udpTryMin = 6 * time.Second // WireGuard sends a handshake every 5s at most
}

// A site's tunnel through a UDP path that can be blocked: site -> front -> node.
func TestFallbackBindTunnel(t *testing.T) {
	siteKey, _ := wgtypes.GeneratePrivateKey()
	nodeKey, _ := wgtypes.GeneratePrivateKey()

	nodeTun := tuntest.NewChannelTUN()
	node := device.NewDevice(nodeTun.TUN(), wgConn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer node.Close()
	sitePub, nodePub := siteKey.PublicKey(), nodeKey.PublicKey()
	configure(t, node, fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=10.9.0.1/32\n", hex.EncodeToString(nodeKey[:]), hex.EncodeToString(sitePub[:])))
	nodePort := listenPort(t, node)

	var blocked atomic.Bool
	blocked.Store(true)
	front := udpForwarder(t, nodePort, &blocked)

	// What gerbil does: a socket to WireGuard for each connection
	var mu sync.Mutex
	var toNode *net.UDPConn
	var overTCP atomic.Int64
	dialer, _ := relaytest.Start(t, func(path string, packet []byte, send func([]byte)) {
		if path != tcprelay.PathWireGuard {
			t.Errorf("connected to %s", path)
		}
		overTCP.Add(1)
		mu.Lock()
		defer mu.Unlock()
		if toNode == nil {
			toNode = dialUDP(t, nodePort)
			go copyPackets(toNode, send)
		}
		_, _ = toNode.Write(packet)
	})

	siteTun := tuntest.NewChannelTUN()
	b := NewFallbackBind(wgConn.NewDefaultBind())
	site := device.NewDevice(siteTun.TUN(), b, device.NewLogger(device.LogLevelSilent, ""))
	defer site.Close()
	defer b.Stop()
	if err := site.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=10.9.0.2/32\nendpoint=127.0.0.1:%d\n", hex.EncodeToString(siteKey[:]), hex.EncodeToString(nodePub[:]), front)); err != nil {
		t.Fatal(err)
	}
	if err := b.Start(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(front)), func() {
		_ = site.LookupPeer(device.NoisePublicKey(nodePub)).SendHandshakeInitiation(false)
	}, dialer, false); err != nil {
		t.Fatal(err)
	}
	if err := site.Up(); err != nil {
		t.Fatal(err)
	}

	ping := func(what string) {
		t.Helper()
		siteTun.Outbound <- tuntest.Ping(netip.MustParseAddr("10.9.0.2"), netip.MustParseAddr("10.9.0.1"))
		receive(t, nodeTun, what+": site to node")
		nodeTun.Outbound <- tuntest.Ping(netip.MustParseAddr("10.9.0.1"), netip.MustParseAddr("10.9.0.2"))
		receive(t, siteTun, what+": node to site")
	}

	ping("UDP blocked")
	if !b.BlockedServer().IsValid() {
		t.Fatal("tunnel works without TCP although UDP is blocked")
	}
	time.Sleep(8 * time.Second) // a try over UDP fails meanwhile
	ping("after a failed try over UDP")
	if !b.BlockedServer().IsValid() {
		t.Fatal("went back to UDP although it is blocked")
	}

	blocked.Store(false)
	for deadline := time.Now().Add(30 * time.Second); b.BlockedServer().IsValid(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("never went back to UDP")
		}
	}
	ping("UDP works again")
	n := overTCP.Load()
	ping("on UDP")
	if overTCP.Load() != n {
		t.Error("packets still go over TCP")
	}
}

func configure(t *testing.T, dev *device.Device, cfg string) {
	t.Helper()
	if err := dev.IpcSet(cfg); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
}

func listenPort(t *testing.T, dev *device.Device) int {
	t.Helper()
	cfg, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	var port int
	for _, line := range strings.Split(cfg, "\n") {
		if _, err := fmt.Sscanf(line, "listen_port=%d", &port); err == nil {
			return port
		}
	}
	t.Fatal("no listen port")
	return 0
}

func dialUDP(t *testing.T, port int) *net.UDPConn {
	t.Helper()
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Error(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func copyPackets(from *net.UDPConn, send func([]byte)) {
	buf := make([]byte, 1500)
	for {
		n, err := from.Read(buf)
		if err != nil {
			return
		}
		send(buf[:n])
	}
}

// udpForwarder forwards one client's packets to port, unless blocked.
func udpForwarder(t *testing.T, port int, blocked *atomic.Bool) int {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close() })
	back := dialUDP(t, port)
	var client atomic.Pointer[net.UDPAddr]
	go copyPackets(back, func(p []byte) {
		if to := client.Load(); to != nil && !blocked.Load() {
			_, _ = front.WriteToUDP(p, to)
		}
	})
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			client.Store(from)
			if !blocked.Load() {
				_, _ = back.Write(buf[:n])
			}
		}
	}()
	return front.LocalAddr().(*net.UDPAddr).Port
}

func receive(t *testing.T, tun *tuntest.ChannelTUN, what string) {
	t.Helper()
	select {
	case <-tun.Inbound:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s: nothing arrived", what)
	}
}
