//go:build !linux && (!darwin || ios)

package nativessh

import "errors"

// VerifySystemPassword is only supported on Linux and macOS; elsewhere it always
// returns an error so that password authentication is never accepted.
func VerifySystemPassword(username, password string) error {
	return errors.New("password authentication not supported on this platform")
}
