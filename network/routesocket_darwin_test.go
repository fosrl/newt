//go:build darwin

package network

import (
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// These tests change the real routing table, so they need root:
//
//	sudo go test ./network -run RouteSocket -v
//
// They only touch 198.18.0.0/15 (reserved for benchmarking, RFC 2544) and
// remove every route they add. Each case adds the same kind of route twice,
// once through the routing socket and once through route(8), and checks that
// the kernel reports the same route for both.
//
// To also check routes on a tunnel interface, bring the client up and set
//
//	NEWT_TEST_TUN_IFACE=utunN NEWT_TEST_TUN_SRC=<the tunnel's IPv4 address>

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root: sudo go test ./network -run RouteSocket -v")
	}
}

// execRouteAdd is what DarwinAddRouteWithSource ran before the routing socket.
func execRouteAdd(destination, gateway, iface, source string) error {
	args := []string{"-q", "-n", "add", "-inet", destination}
	if gateway != "" {
		args = append(args, "-gateway", gateway)
	} else {
		args = append(args, "-interface", iface)
	}
	if source != "" {
		args = append(args, "-ifa", source)
	}
	out, err := exec.Command("route", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("route %v: %v: %s", args, err, out)
	}
	return nil
}

func execRouteDelete(destination string) {
	_ = exec.Command("route", "-q", "-n", "delete", "-inet", destination).Run()
}

// probeAddr is an address inside destination, for `route get`.
func probeAddr(destination string) string {
	addr, _, _ := strings.Cut(destination, "/")
	if strings.HasSuffix(addr, ".0") {
		addr = strings.TrimSuffix(addr, ".0") + ".5"
	}
	return addr
}

func routeGetVerbose(addr string) string {
	out, _ := exec.Command("route", "-n", "-v", "get", addr).CombinedOutput()
	return string(out)
}

func sortedFlags(r darwinRoute) []string {
	flags := slices.Clone(r.flags)
	slices.Sort(flags)
	return flags
}

type routeCase struct {
	name               string
	socketDst, execDst string
	gateway, iface     string
	source             string
}

func routeCases(t *testing.T) []routeCase {
	cases := []routeCase{
		{name: "host route via lo0", socketDst: "198.18.10.1", execDst: "198.18.20.1", iface: "lo0"},
		{name: "/32 via lo0 with -ifa", socketDst: "198.18.10.2/32", execDst: "198.18.20.2/32", iface: "lo0", source: "127.0.0.1"},
		{name: "/24 via lo0", socketDst: "198.18.11.0/24", execDst: "198.18.21.0/24", iface: "lo0"},
		{name: "/32 via gateway", socketDst: "198.18.10.3/32", execDst: "198.18.20.3/32", gateway: "127.0.0.1"},
	}

	// The bypass route shape: on-link through the physical interface, where
	// the kernel's ARP code checks the link-layer gateway.
	if def, err := darwinRouteGet("default"); err == nil && def.iface != "" && !strings.HasPrefix(def.iface, "utun") {
		cases = append(cases, routeCase{name: "/32 on-link via " + def.iface, socketDst: "198.18.10.4/32", execDst: "198.18.20.4/32", iface: def.iface})
	} else {
		t.Logf("no physical default interface found, skipping the on-link case")
	}

	if tun := os.Getenv("NEWT_TEST_TUN_IFACE"); tun != "" {
		src := os.Getenv("NEWT_TEST_TUN_SRC")
		cases = append(cases,
			routeCase{name: "/32 via " + tun, socketDst: "198.18.10.5/32", execDst: "198.18.20.5/32", iface: tun, source: src},
			routeCase{name: "/24 via " + tun, socketDst: "198.18.12.0/24", execDst: "198.18.22.0/24", iface: tun, source: src},
		)
	}
	return cases
}

func TestRouteSocketMatchesRouteCommand(t *testing.T) {
	requireRoot(t)

	for _, c := range routeCases(t) {
		t.Run(c.name, func(t *testing.T) {
			t.Cleanup(func() {
				execRouteDelete(c.socketDst)
				execRouteDelete(c.execDst)
			})

			if err := darwinRouteSocketAdd(c.socketDst, c.gateway, c.iface, c.source); err != nil {
				t.Fatalf("routing socket add %s: %v", c.socketDst, err)
			}
			if err := execRouteAdd(c.execDst, c.gateway, c.iface, c.source); err != nil {
				t.Fatalf("route(8) add %s: %v", c.execDst, err)
			}

			sock, err := darwinRouteGet(probeAddr(c.socketDst))
			if err != nil {
				t.Fatalf("route get for socket route: %v", err)
			}
			ex, err := darwinRouteGet(probeAddr(c.execDst))
			if err != nil {
				t.Fatalf("route get for route(8) route: %v", err)
			}

			if !strings.HasPrefix(sock.destination, "198.18.1") {
				t.Errorf("socket route not installed: route get found %+v", sock)
			}
			if sock.mask != ex.mask {
				t.Errorf("mask: socket %q, route(8) %q", sock.mask, ex.mask)
			}
			if sock.gateway != ex.gateway {
				t.Errorf("gateway: socket %q, route(8) %q", sock.gateway, ex.gateway)
			}
			if sock.iface != ex.iface {
				t.Errorf("interface: socket %q, route(8) %q", sock.iface, ex.iface)
			}
			if !slices.Equal(sortedFlags(sock), sortedFlags(ex)) {
				t.Errorf("flags: socket %v, route(8) %v", sortedFlags(sock), sortedFlags(ex))
			}

			// route get doesn't show the source (-ifa) address; the verbose
			// output lists every sockaddr, so log both for a side by side look.
			t.Logf("socket route:\n%s", routeGetVerbose(probeAddr(c.socketDst)))
			t.Logf("route(8) route:\n%s", routeGetVerbose(probeAddr(c.execDst)))

			if err := darwinRouteSocketAdd(c.socketDst, c.gateway, c.iface, c.source); !isRouteSocketExists(err) {
				t.Errorf("adding %s twice: got %v, want EEXIST", c.socketDst, err)
			}

			if err := darwinRouteSocketDelete(c.socketDst); err != nil {
				t.Fatalf("routing socket delete %s: %v", c.socketDst, err)
			}
			if after, err := darwinRouteGet(probeAddr(c.socketDst)); err == nil && after.destination == strings.Split(c.socketDst, "/")[0] {
				t.Errorf("route %s still installed after delete: %+v", c.socketDst, after)
			}
			if err := darwinRouteSocketDelete(c.socketDst); !isRouteSocketNotFound(err) {
				t.Errorf("deleting %s twice: got %v, want ESRCH", c.socketDst, err)
			}
		})
	}
}

// TestRouteSocketSpeed adds and removes the same 200 routes both ways and
// logs how long each took.
func TestRouteSocketSpeed(t *testing.T) {
	requireRoot(t)

	const n = 200
	dsts := make([]string, n)
	for i := range dsts {
		dsts[i] = fmt.Sprintf("198.18.%d.%d/32", 100+i/250, 1+i%250)
	}
	t.Cleanup(func() {
		for _, d := range dsts {
			execRouteDelete(d)
		}
	})

	start := time.Now()
	for _, d := range dsts {
		if err := darwinRouteSocketAdd(d, "", "lo0", ""); err != nil {
			t.Fatalf("routing socket add %s: %v", d, err)
		}
	}
	for _, d := range dsts {
		if err := darwinRouteSocketDelete(d); err != nil {
			t.Fatalf("routing socket delete %s: %v", d, err)
		}
	}
	socketTime := time.Since(start)

	start = time.Now()
	for _, d := range dsts {
		if err := execRouteAdd(d, "", "lo0", ""); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range dsts {
		execRouteDelete(d)
	}
	execTime := time.Since(start)

	t.Logf("%d adds + %d deletes: routing socket %v, route(8) %v", n, n, socketTime, execTime)
}
