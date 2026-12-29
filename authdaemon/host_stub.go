//go:build !linux && (!darwin || ios)

package authdaemon

import "fmt"

var errUnsupported = fmt.Errorf("auth-daemon PAM agent is only supported on Linux and macOS")

// writeCACertIfNotExists returns an error on unsupported platforms.
func writeCACertIfNotExists(path, contents string, force bool) error {
	return errUnsupported
}

// ensureUser returns an error on unsupported platforms.
func ensureUser(username string, meta ConnectionMetadata, generateRandomPassword bool) error {
	return errUnsupported
}

// writePrincipals returns an error on unsupported platforms.
func writePrincipals(path, username, niceId string) error {
	return errUnsupported
}
