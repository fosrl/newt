//go:build !darwin

package network

func darwinRouteSocketAdd(destination, gateway, interfaceName, sourceIP string) error {
	return errRouteSocketUnsupported
}

func darwinRouteSocketDelete(destination string) error {
	return errRouteSocketUnsupported
}

func isRouteSocketExists(err error) bool   { return false }
func isRouteSocketNotFound(err error) bool { return false }
