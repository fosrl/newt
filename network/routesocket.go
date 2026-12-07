package network

import (
	"errors"
	"os"
)

// errRouteSocketUnsupported means the routing socket path can't express this
// route (not darwin, IPv6, an unparseable destination...). The caller falls
// back to running route(8).
var errRouteSocketUnsupported = errors.New("route not supported by routing socket path")

// darwinRouteSocketDisabled reports whether NEWT_DARWIN_ROUTE_EXEC is set,
// which turns the routing socket path off so every darwin route goes through
// route(8) as it did before.
func darwinRouteSocketDisabled() bool {
	switch os.Getenv("NEWT_DARWIN_ROUTE_EXEC") {
	case "", "0", "false":
		return false
	}
	return true
}
