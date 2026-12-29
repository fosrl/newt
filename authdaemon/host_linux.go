//go:build linux

package authdaemon

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"

	"github.com/fosrl/newt/logger"
)

// sudoGroup returns the name of the sudo group (wheel or sudo) that exists on the system. Prefers wheel.
func sudoGroup() string {
	f, err := os.Open("/etc/group")
	if err != nil {
		return "sudo"
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	hasWheel := false
	hasSudo := false
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "wheel:") {
			hasWheel = true
		}
		if strings.HasPrefix(line, "sudo:") {
			hasSudo = true
		}
	}
	if hasWheel {
		return "wheel"
	}
	if hasSudo {
		return "sudo"
	}
	return "sudo"
}

// setRandomPassword generates a random password and sets it for username via chpasswd.
// Used when GenerateRandomPassword is true so SSH with PermitEmptyPasswords no can accept the user.
func setRandomPassword(username string) error {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Errorf("generate password: %w", err)
	}
	password := hex.EncodeToString(b)
	cmd := exec.Command("chpasswd")
	cmd.Stdin = strings.NewReader(username + ":" + password)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("chpasswd: %w (output: %s)", err, string(out))
	}
	return nil
}

const skelDir = "/etc/skel"

// copySkelInto copies files from srcDir (e.g. /etc/skel) into dstDir (e.g. user's home).
// Only creates files that don't already exist. All created paths are chowned to uid:gid.
func copySkelInto(srcDir, dstDir string, uid, gid int) {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		if !os.IsNotExist(err) {
			logger.Warn("auth-daemon: read %s: %v", srcDir, err)
		}
		return
	}
	for _, e := range entries {
		name := e.Name()
		src := filepath.Join(srcDir, name)
		dst := filepath.Join(dstDir, name)
		if e.IsDir() {
			if st, err := os.Stat(dst); err == nil && st.IsDir() {
				copySkelInto(src, dst, uid, gid)
				continue
			}
			if err := os.MkdirAll(dst, 0755); err != nil {
				logger.Warn("auth-daemon: mkdir %s: %v", dst, err)
				continue
			}
			if err := os.Chown(dst, uid, gid); err != nil {
				logger.Warn("auth-daemon: chown %s: %v", dst, err)
			}
			copySkelInto(src, dst, uid, gid)
			continue
		}
		if _, err := os.Stat(dst); err == nil {
			continue
		}
		data, err := os.ReadFile(src)
		if err != nil {
			logger.Warn("auth-daemon: read %s: %v", src, err)
			continue
		}
		if err := os.WriteFile(dst, data, 0644); err != nil {
			logger.Warn("auth-daemon: write %s: %v", dst, err)
			continue
		}
		if err := os.Chown(dst, uid, gid); err != nil {
			logger.Warn("auth-daemon: chown %s: %v", dst, err)
		}
	}
}

// setUserGroups sets the user's supplementary groups to exactly groups (local mirrors metadata).
// When groups is empty, clears all supplementary groups (usermod -G "").
func setUserGroups(username string, groups []string) {
	list := strings.Join(groups, ",")
	cmd := exec.Command("usermod", "-G", list, username)
	if out, err := cmd.CombinedOutput(); err != nil {
		logger.Warn("auth-daemon: usermod -G %s: %v (output: %s)", list, err, string(out))
	} else {
		logger.Info("auth-daemon: set %s supplementary groups to %s", username, list)
	}
}

func createUser(username string, meta ConnectionMetadata, generateRandomPassword bool) error {
	args := []string{"-s", "/bin/bash"}
	if meta.Homedir {
		args = append(args, "-m")
	} else {
		args = append(args, "-M")
	}
	args = append(args, username)
	cmd := exec.Command("useradd", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("useradd %s: %w (output: %s)", username, err, string(out))
	}
	logger.Info("auth-daemon: created user %s (homedir=%v)", username, meta.Homedir)
	if generateRandomPassword {
		if err := setRandomPassword(username); err != nil {
			logger.Warn("auth-daemon: set random password for %s: %v", username, err)
		} else {
			logger.Info("auth-daemon: set random password for %s (PermitEmptyPasswords no)", username)
		}
	}
	if meta.Homedir {
		if u, err := user.Lookup(username); err == nil && u.HomeDir != "" {
			uid, gid := mustAtoi(u.Uid), mustAtoi(u.Gid)
			copySkelInto(skelDir, u.HomeDir, uid, gid)
		}
	}
	setUserGroups(username, desiredGroups(meta))
	switch meta.SudoMode {
	case "full":
		if err := configurePasswordlessSudo(username); err != nil {
			logger.Warn("auth-daemon: configure passwordless sudo for %s: %v", username, err)
		}
	case "commands":
		if len(meta.SudoCommands) > 0 {
			if err := configureSudoCommands(username, meta.SudoCommands); err != nil {
				logger.Warn("auth-daemon: configure sudo commands for %s: %v", username, err)
			}
		}
	default:
		removeSudoers(username)
	}
	return nil
}

// ensureHomeDir creates the user's home from /etc/skel if missing, and fills in
// skel files missing from an existing one.
func ensureHomeDir(u *user.User) {
	if u.HomeDir == "" {
		return
	}
	uid, gid := mustAtoi(u.Uid), mustAtoi(u.Gid)
	if st, err := os.Stat(u.HomeDir); err != nil || !st.IsDir() {
		if err := os.MkdirAll(u.HomeDir, 0755); err != nil {
			logger.Warn("auth-daemon: mkdir %s: %v", u.HomeDir, err)
		} else {
			_ = os.Chown(u.HomeDir, uid, gid)
			copySkelInto(skelDir, u.HomeDir, uid, gid)
			logger.Info("auth-daemon: created home %s for %s", u.HomeDir, u.Username)
		}
	} else {
		// Ensure .bashrc etc. exist (e.g. home existed but was empty or skel was minimal)
		copySkelInto(skelDir, u.HomeDir, uid, gid)
	}
}
