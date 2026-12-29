//go:build !windows && !darwin

package nativessh

import (
	"bufio"
	"os"
	"strings"
)

// loginShell reads /etc/passwd and returns the login shell for the named user.
// Returns "" if the user is not found or the file cannot be read.
func loginShell(username string) string {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return ""
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		// Fields: username:password:uid:gid:gecos:home:shell
		fields := strings.SplitN(line, ":", 7)
		if len(fields) == 7 && fields[0] == username {
			return fields[6]
		}
	}
	_ = scanner.Err()
	return ""
}

// limitGroups returns groups unchanged; Linux allows 65536 of them.
func limitGroups(_ uint32, groups []uint32) []uint32 {
	return groups
}
