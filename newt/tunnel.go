package newt

import (
	"fmt"
	"net/netip"
	"runtime"

	"github.com/fosrl/newt/bind"
	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/network"
	"github.com/fosrl/newt/util"
	"github.com/fosrl/newt/wgdevice"
	"golang.zx2c4.com/wireguard/device"
	wtun "golang.zx2c4.com/wireguard/tun"
)

// updateRemoteExitNodeSubnets replaces the set of active remote exit node
// subnets with the given list, updating WireGuard AllowedIPs and native
// routes to match.
func (n *Newt) updateRemoteExitNodeSubnets(subnets []string) {
	if n.config.UseNativeMainInterface && len(n.activeRemoteSubnets) > 0 {
		toRemove := make([]string, 0)
		newSet := make(map[string]bool, len(subnets))
		for _, s := range subnets {
			newSet[s] = true
		}
		for _, s := range n.activeRemoteSubnets {
			if !newSet[s] {
				toRemove = append(toRemove, s)
			}
		}
		if len(toRemove) > 0 {
			if err := network.RemoveRoutes(toRemove, n.config.NativeMainInterfaceName); err != nil {
				logger.Warn("Failed to remove old subnet routes: %v", err)
			}
		}
	}

	if err := n.dev.SetExitNodeAllowedIPs(n.exitNodeAllowedIPs(subnets)); err != nil {
		logger.Warn("Failed to update WireGuard AllowedIPs: %v", err)
	}

	if n.config.UseNativeMainInterface && len(subnets) > 0 {
		existing := make(map[string]bool, len(n.activeRemoteSubnets))
		for _, s := range n.activeRemoteSubnets {
			existing[s] = true
		}
		toAdd := make([]string, 0)
		for _, s := range subnets {
			if !existing[s] {
				toAdd = append(toAdd, s)
			}
		}
		if len(toAdd) > 0 {
			if err := n.addNativeRoutes(toAdd); err != nil {
				logger.Warn("Failed to add new subnet routes: %v", err)
			}
		}
	}

	n.activeRemoteSubnets = append([]string{}, subnets...)
	logger.Info("Updated remote exit node subnets: %d total", len(subnets))
}

// exitNodeAllowedIPs returns what is reached through the exit node: its own address
// and the given subnets behind it.
func (n *Newt) exitNodeAllowedIPs(subnets []string) []string {
	return append([]string{n.wgData.ServerIP + "/32"}, subnets...)
}

// openDevice starts the WireGuard device, without any peers yet.
func (n *Newt) openDevice() error {
	port := n.config.Port
	if port == 0 {
		random, err := util.FindAvailableUDPPort(49152, 65535)
		if err != nil {
			return fmt.Errorf("find an available port: %w", err)
		}
		port = random
	}
	conn, err := wgdevice.ListenUDP(port)
	if err != nil {
		return fmt.Errorf("create UDP socket: %w", err)
	}
	socket, err := bind.New(conn)
	if err != nil {
		conn.Close()
		return err
	}
	n.dev, err = wgdevice.New(n.privateKey, socket, n.config.MTU, device.NewLogger(
		util.MapToWireGuardLogLevel(n.loggerLevel),
		"wireguard: ",
	))
	if err != nil {
		return err
	}
	n.socket = socket
	if n.config.UseNativeInterface {
		if err := n.openSharedInterface(); err != nil {
			n.dev.Close()
			return fmt.Errorf("create native interface: %w", err)
		}
	}
	logger.Debug("WireGuard listens on UDP port %d", port)
	return nil
}

// openSharedInterface creates the interface that both tunnels use with --native. It
// stays as long as the device. The addresses come later, from the server.
func (n *Newt) openSharedInterface() error {
	name := n.config.InterfaceName
	if runtime.GOOS == "darwin" {
		var err error
		if name, err = network.FindUnusedUTUN(); err != nil {
			return fmt.Errorf("find an unused utun: %w", err)
		}
	}
	shared, err := wtun.CreateTUN(name, n.config.MTU)
	if err != nil {
		return err
	}
	if realName, err := shared.Name(); err == nil {
		name = realName
	}
	n.config.InterfaceName, n.config.NativeMainInterfaceName = name, name
	n.dev.SetSharedInterface(shared)
	if n.sharedUAPI, err = n.dev.ServeUAPI(name); err != nil {
		logger.Warn("Failed to listen on the control socket of %s: %v", name, err)
	}
	return nil
}

// setNativeAddress puts the site's address on the main tunnel on the native
// interface. On the shared one it replaces the address from the last connection.
func (n *Newt) setNativeAddress() error {
	addr := n.wgData.TunnelIP + "/32"
	if parsed, err := netip.ParseAddr(n.wgData.TunnelIP); err != nil {
		return err
	} else {
		n.dev.SetMainAddress(parsed)
	}
	if !n.config.UseNativeInterface {
		return network.ConfigureInterface(n.config.NativeMainInterfaceName, addr, n.config.MTU)
	}
	if n.nativeAddress == addr {
		return nil
	}
	if n.nativeAddress != "" {
		if err := network.RemoveSecondaryAddress(n.config.NativeMainInterfaceName, n.nativeAddress); err != nil {
			logger.Warn("Failed to remove the old tunnel address %s: %v", n.nativeAddress, err)
		}
		n.nativeAddress = ""
	}
	if err := network.ConfigureInterface(n.config.NativeMainInterfaceName, addr, n.config.MTU); err != nil {
		return err
	}
	n.nativeAddress = addr
	return nil
}

// addNativeRoutes routes subnets through the main tunnel. The exit node only
// accepts packets from the site's address on that tunnel, and the interface can
// have the clients' one too.
func (n *Newt) addNativeRoutes(subnets []string) error {
	name := n.config.NativeMainInterfaceName
	if err := network.AddRoutesWithSource(subnets, name, n.wgData.TunnelIP); err != nil {
		return err
	}
	return network.LinuxSetRouteSource(subnets, name, n.wgData.TunnelIP)
}

// closeDevice closes the WireGuard device and its socket. Close the clients first.
func (n *Newt) closeDevice() {
	if n.sharedUAPI != nil {
		_ = n.sharedUAPI.Close()
		n.sharedUAPI = nil
	}
	if n.dev != nil {
		n.dev.Close()
	}
}

func (n *Newt) closeWgTunnel() {
	if n.pingStopChan != nil {
		close(n.pingStopChan)
		n.pingStopChan = nil
	}

	if n.browserGatewayStop != nil {
		n.browserGatewayStop()
		n.browserGatewayStop = nil
		n.browserGateway = nil
	}

	if n.pm != nil {
		n.pm.Stop()
		n.currentPM.Store(nil)
		n.pm = nil
	}

	if n.config.UseNativeMainInterface {
		toRemove := make([]string, 0, len(n.activeRemoteSubnets)+1)
		if n.wgData.ServerIP != "" {
			toRemove = append(toRemove, n.wgData.ServerIP+"/32")
		}
		toRemove = append(toRemove, n.activeRemoteSubnets...)
		if len(toRemove) > 0 {
			if err := network.RemoveRoutes(toRemove, n.config.NativeMainInterfaceName); err != nil {
				logger.Warn("Failed to remove native main tunnel routes: %v", err)
			}
		}
		n.activeRemoteSubnets = nil
	}

	n.clientsStopDirectRelay()
	if n.mainUAPI != nil {
		_ = n.mainUAPI.Close()
		n.mainUAPI = nil
	}
	if n.dev != nil {
		n.udpBlockedServer = n.dev.RemoveExitNode()
		n.dev.SetMainInterface(nil)
	}
	n.tnet = nil
}
