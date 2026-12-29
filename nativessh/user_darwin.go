//go:build darwin

package nativessh

import (
	"os/exec"
	"slices"
	"strings"
)

const (
	// maxGroups is NGROUPS_MAX. setgroups fails with EINVAL above it, which
	// would stop the process from starting.
	maxGroups = 16

	adminGID = 80
)

// loginShell returns the login shell configured for the named user. macOS
// accounts live in Directory Services, not /etc/passwd. Returns "" if it
// can't be read.
func loginShell(username string) string {
	out, err := exec.Command("/usr/bin/dscl", "/Search", "-read", "/Users/"+username, "UserShell").Output()
	if err != nil {
		return ""
	}
	_, shell, ok := strings.Cut(string(out), "UserShell:")
	if !ok {
		return ""
	}
	return strings.TrimSpace(shell)
}

// limitGroups trims groups to what the kernel accepts, keeping the primary
// group and admin ahead of the rest.
func limitGroups(gid uint32, groups []uint32) []uint32 {
	out := []uint32{gid}
	if slices.Contains(groups, adminGID) && gid != adminGID {
		out = append(out, adminGID)
	}
	for _, g := range groups {
		if len(out) == maxGroups {
			break
		}
		if !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	return out
}
