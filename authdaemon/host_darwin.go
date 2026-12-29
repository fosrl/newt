//go:build darwin && !ios

package authdaemon

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/fosrl/newt/internal/opendirectory"
	"github.com/fosrl/newt/logger"
)

const (
	defaultShell = "/bin/zsh"
	staffGID     = "20" // primary group of every regular macOS account

	// Regular macOS accounts start at 501. Directory accounts cached on the
	// Mac have very large generated UIDs, so those are ignored when picking
	// the next one.
	minUID = 501
	maxUID = 60000
)

// createUserMu stops two connections from picking the same free UID.
var createUserMu sync.Mutex

// run executes a system tool and includes its output in any error.
func run(name string, args ...string) error {
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w (output: %s)", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// sudoGroup returns the macOS administrators group.
func sudoGroup() string {
	return "admin"
}

// nextUID returns the UID after the highest one in use by a regular local
// account. Gaps are not filled, so a new account doesn't take over files left
// behind by a deleted one.
func nextUID() (string, error) {
	out, err := exec.Command("/usr/bin/dscl", ".", "-list", "/Users", "UniqueID").Output()
	if err != nil {
		return "", fmt.Errorf("list users: %w", err)
	}
	next := highestUID(string(out)) + 1
	for ; next < maxUID; next++ {
		uid := strconv.Itoa(next)
		// Directory accounts aren't in the local list.
		if _, err := user.LookupId(uid); err != nil {
			return uid, nil
		}
	}
	return "", fmt.Errorf("no free UID below %d", maxUID)
}

// highestUID returns the highest regular UID in `dscl -list /Users UniqueID`
// output, or minUID-1 if there is none.
func highestUID(list string) int {
	highest := minUID - 1
	for line := range strings.Lines(list) {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		uid, err := strconv.Atoi(fields[len(fields)-1])
		if err == nil && uid > highest && uid < maxUID {
			highest = uid
		}
	}
	return highest
}

func createUser(username string, meta ConnectionMetadata, generateRandomPassword bool) error {
	if err := createUserRecord(username); err != nil {
		return err
	}
	logger.Info("auth-daemon: created user %s (homedir=%v)", username, meta.Homedir)

	if generateRandomPassword {
		if err := setRandomPassword(username); err != nil {
			logger.Warn("auth-daemon: set random password for %s: %v", username, err)
		} else {
			logger.Info("auth-daemon: set random password for %s", username)
		}
	}

	u, err := user.Lookup(username)
	if err != nil {
		return fmt.Errorf("lookup created user %s: %w", username, err)
	}
	return reconcileUser(u, meta)
}

// createUserRecord adds a standard account with no usable password that is
// hidden from the login window.
func createUserRecord(username string) error {
	// The name becomes part of a dscl record path.
	if strings.HasPrefix(username, "-") || strings.ContainsAny(username, "/ \t\n") {
		return fmt.Errorf("invalid username %q", username)
	}

	createUserMu.Lock()
	defer createUserMu.Unlock()

	uid, err := nextUID()
	if err != nil {
		return err
	}
	record := "/Users/" + username
	if err := run("/usr/bin/dscl", ".", "-create", record); err != nil {
		return fmt.Errorf("create user %s: %w", username, err)
	}
	for _, attr := range [][2]string{
		{"UniqueID", uid},
		{"PrimaryGroupID", staffGID},
		{"NFSHomeDirectory", "/Users/" + username},
		{"UserShell", defaultShell},
		{"RealName", username},
		{"Password", "*"},
		{"IsHidden", "1"},
	} {
		if err := run("/usr/bin/dscl", ".", "-create", record, attr[0], attr[1]); err != nil {
			// Don't leave a half-configured account for the next
			// connection to find.
			if delErr := run("/usr/bin/dscl", ".", "-delete", record); delErr != nil {
				logger.Warn("auth-daemon: remove incomplete user %s: %v", username, delErr)
			}
			return fmt.Errorf("set %s for user %s: %w", attr[0], username, err)
		}
	}
	return nil
}

// setRandomPassword sets a random password for username.
func setRandomPassword(username string) error {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Errorf("generate password: %w", err)
	}
	return opendirectory.SetPassword(username, hex.EncodeToString(b))
}

// directGroups returns the groups that list username as a member in
// `dscl -list /Groups GroupMembership` output.
func directGroups(list, username string) []string {
	var out []string
	for line := range strings.Lines(list) {
		fields := strings.Fields(line)
		if len(fields) > 1 && slices.Contains(fields[1:], username) {
			out = append(out, fields[0])
		}
	}
	return out
}

// setUserGroups makes the user's direct memberships in local groups exactly
// groups. Memberships macOS computes itself (everyone, localaccounts, nested
// groups) are not affected.
func setUserGroups(username string, groups []string) {
	out, err := exec.Command("/usr/bin/dscl", ".", "-list", "/Groups", "GroupMembership").Output()
	if err != nil {
		logger.Warn("auth-daemon: list groups: %v", err)
		return
	}
	current := directGroups(string(out), username)

	edit := func(op, group string) {
		if err := run("/usr/sbin/dseditgroup", "-o", "edit", "-n", ".", op, username, "-t", "user", group); err != nil {
			logger.Warn("auth-daemon: change membership of %s in group %s: %v", username, group, err)
		}
	}
	for _, g := range current {
		if !slices.Contains(groups, g) {
			edit("-d", g)
		}
	}
	for _, g := range groups {
		if !slices.Contains(current, g) {
			edit("-a", g)
		}
	}
	logger.Info("auth-daemon: set %s supplementary groups to %s", username, strings.Join(groups, ","))
}

// ensureHomeDir creates the user's home from the system template if missing.
func ensureHomeDir(u *user.User) {
	if u.HomeDir == "" {
		return
	}
	if st, err := os.Stat(u.HomeDir); err == nil && st.IsDir() {
		return
	}
	if err := run("/usr/sbin/createhomedir", "-c", "-u", u.Username); err != nil {
		logger.Warn("auth-daemon: create home for %s: %v", u.Username, err)
		return
	}
	// createhomedir can report success without creating anything.
	if _, err := os.Stat(u.HomeDir); err != nil {
		logger.Warn("auth-daemon: createhomedir did not create %s: %v", u.HomeDir, err)
		return
	}
	logger.Info("auth-daemon: created home %s for %s", u.HomeDir, u.Username)
}
