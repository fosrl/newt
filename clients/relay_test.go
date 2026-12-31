package clients

import (
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/fosrl/newt/bind"
	"github.com/fosrl/newt/netstack2"
	"github.com/fosrl/newt/wgdevice"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// A relayed client's WireGuard packets reach the site inside the main tunnel, so
// they go through the site's one WireGuard device twice. Moving a lot of data both
// ways shows whether the two passes can block each other.
func TestRelayedClientThroughMainTunnel(t *testing.T) {
	const mtu = 1280
	siteMain, exitNodeIP := netip.MustParseAddr("100.89.0.2"), netip.MustParseAddr("100.89.0.1")
	siteClients, clientIP := netip.MustParseAddr("100.90.0.1"), netip.MustParseAddr("100.90.0.5")
	siteKey, _ := wgtypes.GeneratePrivateKey()
	exitNodeKey, _ := wgtypes.GeneratePrivateKey()
	clientKey, _ := wgtypes.GeneratePrivateKey()
	sitePub := siteKey.PublicKey()

	netstack := func(ip netip.Addr) (*netstack2.Net, func(conn.Bind, wgtypes.Key, string)) {
		tun, tnet, err := netstack2.CreateNetTUNWithOptions([]netip.Addr{ip}, nil, mtu, netstack2.NetTunOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return tnet, func(b conn.Bind, key wgtypes.Key, peer string) {
			dev := device.NewDevice(tun, b, device.NewLogger(device.LogLevelError, ""))
			t.Cleanup(dev.Close)
			if err := dev.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\n%s", hex.EncodeToString(key[:]), hex.EncodeToString(sitePub[:]), peer)); err != nil {
				t.Fatal(err)
			}
			if err := dev.Up(); err != nil {
				t.Fatal(err)
			}
		}
	}

	// The site
	udp, err := wgdevice.ListenUDP(0)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := bind.New(udp)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := wgdevice.New(siteKey, shared, mtu, device.NewLogger(device.LogLevelError, ""))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dev.Close)
	mainTun, mainNet, err := netstack2.CreateNetTUNWithOptions([]netip.Addr{siteMain}, nil, mtu, netstack2.NetTunOptions{})
	if err != nil {
		t.Fatal(err)
	}
	clientTun, clientNet, err := netstack2.CreateNetTUNWithOptions([]netip.Addr{siteClients}, nil, mtu, netstack2.NetTunOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dev.SetMainInterface(mainTun)
	dev.SetClientInterface(clientTun)
	service := &WireGuardService{device: dev, sharedBind: shared, Port: shared.GetPort(), othertnet: mainNet}
	if err := service.StartDirectUDPRelay(siteMain.String()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.StopDirectUDPRelay)

	// The exit node, and a client that only sends through it
	exitNodeNet, startExitNode := netstack(exitNodeIP)
	startExitNode(conn.NewDefaultBind(), exitNodeKey, fmt.Sprintf("allowed_ip=%s/32\nendpoint=127.0.0.1:%d\npersistent_keepalive_interval=1", siteMain, shared.GetPort()))
	if err := dev.SetExitNode(wgdevice.ExitNode{PublicKey: exitNodeKey.PublicKey().String(), Endpoint: "0.0.0.0:0", AllowedIPs: []string{exitNodeIP.String() + "/32"}}); err != nil {
		t.Fatal(err)
	}
	relay, err := exitNodeNet.ListenUDP(&net.UDPAddr{Port: 21820})
	if err != nil {
		t.Fatal(err)
	}
	if err := dev.AddClient(clientKey.PublicKey().String(), []string{clientIP.String() + "/32"}, ""); err != nil {
		t.Fatal(err)
	}
	relayedNet, startClient := netstack(clientIP)
	startClient(&packetConnBind{PacketConn: relay}, clientKey, fmt.Sprintf("allowed_ip=%s/32\nendpoint=%s:%d", siteClients, siteMain, shared.GetPort()))

	listener, err := clientNet.ListenTCP(&net.TCPAddr{Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()

	const streams, size = 4, 4 << 20
	done := make(chan error, streams)
	for range streams {
		go func() {
			c, err := relayedNet.DialTCP(&net.TCPAddr{IP: siteClients.AsSlice(), Port: 80})
			if err != nil {
				done <- err
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(50 * time.Second))
			go func() { _, _ = c.Write(make([]byte, size)) }()
			_, err = io.CopyN(io.Discard, c, size)
			done <- err
		}()
	}
	for range streams {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	traffic, err := dev.ClientTraffic()
	if err != nil {
		t.Fatal(err)
	}
	if got := traffic[clientKey.PublicKey().String()]; got.Received < streams*size || got.Sent < streams*size {
		t.Errorf("not all of it went through the client's tunnel: %+v", got)
	}
}

// packetConnBind is a WireGuard bind on top of any PacketConn.
type packetConnBind struct{ net.PacketConn }

func (b *packetConnBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	_ = b.SetReadDeadline(time.Time{})
	return []conn.ReceiveFunc{func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, from, err := b.ReadFrom(bufs[0])
		if err != nil {
			return 0, net.ErrClosed
		}
		sizes[0], eps[0] = n, &conn.StdNetEndpoint{AddrPort: from.(*net.UDPAddr).AddrPort()}
		return 1, nil
	}}, 1, nil
}

// Close is also called before Open, so it can't close anything for good.
func (b *packetConnBind) Close() error         { return b.SetReadDeadline(time.Now()) }
func (b *packetConnBind) SetMark(uint32) error { return nil }
func (b *packetConnBind) BatchSize() int       { return 1 }

func (b *packetConnBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	for _, buf := range bufs {
		if _, err := b.WriteTo(buf, net.UDPAddrFromAddrPort(ep.(*conn.StdNetEndpoint).AddrPort)); err != nil {
			return err
		}
	}
	return nil
}

func (b *packetConnBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	addr, err := netip.ParseAddrPort(s)
	return &conn.StdNetEndpoint{AddrPort: addr}, err
}
