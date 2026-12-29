//go:build darwin && !ios

package nativessh

import "github.com/fosrl/newt/internal/opendirectory"

// VerifySystemPassword authenticates username/password through
// OpenDirectory, which covers local and directory (e.g. Active Directory)
// accounts.
func VerifySystemPassword(username, password string) error {
	return opendirectory.VerifyPassword(username, password)
}
