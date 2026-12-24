package portmap

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/huin/goupnp"
	"github.com/huin/goupnp/dcps/internetgateway2"
	"github.com/huin/goupnp/soap"
)

const (
	upnpDescription     = "Pangolin"
	upnpDiscoverTimeout = 4 * time.Second
	// upnpPortAttempts is how many external ports are tried when they are taken
	upnpPortAttempts = 4

	upnpErrConflict      = 718 // ConflictInMappingEntry
	upnpErrPermanentOnly = 725 // OnlyPermanentLeasesSupported
)

// upnpConnection is the part of the UPnP WAN connection services used here.
type upnpConnection interface {
	AddPortMappingCtx(ctx context.Context, remoteHost string, externalPort uint16, protocol string, internalPort uint16, internalClient string, enabled bool, description string, leaseDuration uint32) error
	DeletePortMappingCtx(ctx context.Context, remoteHost string, externalPort uint16, protocol string) error
	GetExternalIPAddressCtx(ctx context.Context) (string, error)
}

// upnpService is a WAN connection of a router found on the network.
type upnpService struct {
	upnpConnection
	location *url.URL
}

func requestUPnP(ctx context.Context, t target) (*mapping, error) {
	services := discoverUPnP(ctx)
	if len(services) == 0 {
		return nil, fmt.Errorf("%w: no router found", errUnsupported)
	}
	var errs []error
	for _, service := range services {
		// The router's own idea of this host's address, which differs from
		// t.local if it isn't the default gateway
		port, err := strconv.ParseUint(service.location.Port(), 10, 16)
		if err != nil {
			port = 80
		}
		host, err := netip.ParseAddr(service.location.Hostname())
		if err != nil || !host.Is4() {
			continue
		}
		if t.local, err = localAddrTo(netip.AddrPortFrom(host, uint16(port))); err != nil {
			errs = append(errs, err)
			continue
		}
		granted, err := mapUPnP(ctx, service, t)
		if err == nil {
			return granted, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(append(errs, errors.New("no router granted a mapping"))...)
}

// mapUPnP requests a mapping from one router.
func mapUPnP(ctx context.Context, conn upnpConnection, t target) (*mapping, error) {
	external, err := conn.GetExternalIPAddressCtx(ctx)
	if err != nil {
		return nil, fmt.Errorf("get external address: %w", err)
	}
	addr, err := netip.ParseAddr(external)
	if err != nil {
		return nil, fmt.Errorf("external address %q: %w", external, err)
	}

	lease := leaseDuration
	port := t.external
	for attempt := 1; ; {
		err = conn.AddPortMappingCtx(ctx, "", port, "UDP", t.port, t.local.String(), true, upnpDescription, uint32(lease/time.Second))
		if err == nil {
			break
		}
		switch code := upnpErrorCode(err); {
		case code == upnpErrPermanentOnly && lease != 0:
			lease = 0
		case code == upnpErrConflict && attempt < upnpPortAttempts:
			attempt++
			port = uint16(49152 + rand.IntN(65536-49152))
		default:
			return nil, fmt.Errorf("add port mapping: %w", err)
		}
	}

	granted := &mapping{
		external: netip.AddrPortFrom(addr, port),
		lifetime: lease,
		release: func(ctx context.Context) error {
			return conn.DeletePortMappingCtx(ctx, "", port, "UDP")
		},
	}
	if lease == 0 {
		granted.lifetime = leaseDuration // permanent, but still checked now and then
	}
	return granted, nil
}

func upnpErrorCode(err error) int {
	var fault *soap.SOAPFaultError
	if errors.As(err, &fault) {
		return fault.Detail.UPnPError.Errorcode
	}
	return 0
}

// discoverUPnP finds the routers on the network. Routers of either version should
// answer a search for version 1, but some only answer to their own.
func discoverUPnP(ctx context.Context) []upnpService {
	ctx, cancel := context.WithTimeout(ctx, upnpDiscoverTimeout)
	defer cancel()

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		services []upnpService
		seen     = make(map[string]bool)
	)
	for _, deviceType := range []string{
		internetgateway2.URN_WANConnectionDevice_1,
		internetgateway2.URN_WANConnectionDevice_2,
	} {
		wg.Go(func() {
			devices, err := goupnp.DiscoverDevicesCtx(ctx, deviceType)
			if err != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for _, device := range devices {
				if device.Err != nil || device.Root == nil || device.Location == nil || seen[device.Location.String()] {
					continue
				}
				seen[device.Location.String()] = true
				for _, conn := range upnpConnections(device.Root, device.Location) {
					services = append(services, upnpService{conn, device.Location})
				}
			}
		})
	}
	wg.Wait()
	return services
}

func upnpConnections(root *goupnp.RootDevice, location *url.URL) []upnpConnection {
	var conns []upnpConnection
	if clients, err := internetgateway2.NewWANIPConnection2ClientsFromRootDevice(root, location); err == nil {
		for _, c := range clients {
			conns = append(conns, c)
		}
	}
	if clients, err := internetgateway2.NewWANIPConnection1ClientsFromRootDevice(root, location); err == nil {
		for _, c := range clients {
			conns = append(conns, c)
		}
	}
	if clients, err := internetgateway2.NewWANPPPConnection1ClientsFromRootDevice(root, location); err == nil {
		for _, c := range clients {
			conns = append(conns, c)
		}
	}
	return conns
}
