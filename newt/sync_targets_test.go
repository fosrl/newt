package newt

import (
	"testing"

	"github.com/fosrl/newt/healthcheck"
	"github.com/fosrl/newt/proxy"
	"github.com/fosrl/newt/websocket"
)

// The server writes an IPv6 target as "listenPort:[host]:port". A sync that
// lists the targets already running must leave them alone.
func TestHandleSyncKeepsIPv6Targets(t *testing.T) {
	const (
		tunnelIP = "100.89.128.4"
		ipv4     = "192.168.1.10:80"
		ipv6     = "[fd00::10]:80"
	)

	n := &Newt{
		client:        &websocket.Client{},
		pm:            proxy.NewProxyManagerWithoutTNet(),
		healthMonitor: healthcheck.NewMonitor(nil, false),
		wgData:        WgData{TunnelIP: tunnelIP},
	}
	for _, proto := range []string{"tcp", "udp"} {
		targets := TargetData{Targets: []string{"40001:" + ipv4, "40002:" + ipv6}}
		if err := n.updateTargets(n.pm, "add", tunnelIP, proto, targets); err != nil {
			t.Fatalf("add %s targets: %v", proto, err)
		}
	}

	n.handleSync(websocket.WSMessage{Data: map[string]any{
		"proxyTargets": map[string]any{
			"tcp": []string{"40001:" + ipv4, "40002:" + ipv6},
			"udp": []string{"40001:" + ipv4, "40002:" + ipv6},
		},
	}})

	tcp, udp := n.pm.GetTargets()
	for proto, got := range map[string]map[int]string{"tcp": tcp[tunnelIP], "udp": udp[tunnelIP]} {
		if got[40001] != ipv4 || got[40002] != ipv6 {
			t.Errorf("%s targets after sync = %v, want 40001 -> %s and 40002 -> %s", proto, got, ipv4, ipv6)
		}
	}
}
