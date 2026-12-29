//go:build darwin && !ios

package nativessh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fosrl/newt/authdaemon"
	"github.com/fosrl/newt/internal/opendirectory"
	"golang.org/x/crypto/ssh"
)

func TestLimitGroups(t *testing.T) {
	var many []uint32
	for g := uint32(100); g < 130; g++ {
		many = append(many, g)
	}
	many = append(many, adminGID, 20)
	got := limitGroups(20, many)
	if len(got) != maxGroups || got[0] != 20 || got[1] != adminGID {
		t.Fatalf("got %v", got)
	}
	if got := limitGroups(20, []uint32{20, 12}); !slices.Equal(got, []uint32{20, 12}) {
		t.Fatalf("short list changed: %v", got)
	}
}

func TestLoginShell(t *testing.T) {
	if got := loginShell("root"); got != "/bin/sh" {
		t.Fatalf("root shell = %q, want /bin/sh", got)
	}
	if got := loginShell("no-such-user"); got != "" {
		t.Fatalf("missing user shell = %q", got)
	}
}

// TestPTYSessionCloseUnblocksPendingRead covers a client that disconnects
// while the shell is idle at its prompt or running a command.
func TestPTYSessionCloseUnblocksPendingRead(t *testing.T) {
	for _, input := range []string{"", "sleep 300\n"} {
		sess, err := NewPTYSession()
		if err != nil {
			t.Skipf("pty unavailable: %v", err)
		}
		go func() {
			buf := make([]byte, 1024)
			for {
				if _, err := sess.Read(buf); err != nil {
					return
				}
			}
		}()
		time.Sleep(time.Second)
		_, _ = sess.Write([]byte(input))
		time.Sleep(500 * time.Millisecond)
		start := time.Now()
		sess.Close()
		if d := time.Since(start); d > closeTimeout/2 {
			t.Errorf("input %q: Close took %s", input, d)
		}
	}
}

// TestSystemAccountEndToEnd provisions a real account and logs in to it. It
// changes the host, so it only runs as root with NEWT_TEST_ACCOUNTS=1.
func TestSystemAccountEndToEnd(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("NEWT_TEST_ACCOUNTS") != "1" {
		t.Skip("needs root and NEWT_TEST_ACCOUNTS=1")
	}
	const name, password = "p-newttest", "correct horse 7é"
	if SystemUserExists(name) {
		t.Fatalf("%s already exists", name)
	}
	home := "/Users/" + name
	t.Cleanup(func() {
		_ = exec.Command("dseditgroup", "-o", "edit", "-n", ".", "-d", name, "-t", "user", "admin").Run()
		_ = exec.Command("dscl", ".", "-delete", home).Run()
		_ = os.Remove("/etc/sudoers.d/90-pangolin-" + name)
		_ = os.RemoveAll(home)
	})

	dir := t.TempDir()
	daemon, err := authdaemon.NewServer(authdaemon.Config{
		DisableHTTPS:       true,
		CACertPath:         filepath.Join(dir, "ca.pem"),
		PrincipalsFilePath: filepath.Join(dir, "principals"),
	})
	if err != nil {
		t.Fatal(err)
	}
	provision := func(meta authdaemon.ConnectionMetadata) *user.User {
		t.Helper()
		daemon.ProcessConnection(authdaemon.ConnectionRequest{Username: name, Metadata: meta})
		u, err := user.Lookup(name)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}

	// Without a home: no sudo, and no way in with any password.
	provision(authdaemon.ConnectionMetadata{SudoMode: "none"})
	if _, err := os.Stat(home); err == nil {
		t.Error("home created although homedir=false")
	}
	for _, pw := range []string{"", "*", "wrong"} {
		if VerifySystemPassword(name, pw) == nil {
			t.Errorf("password %q accepted for a new account", pw)
		}
	}

	// A later connection adds the home and full sudo.
	u := provision(authdaemon.ConnectionMetadata{SudoMode: "full", Homedir: true, Groups: []string{"_developer"}})
	if u.Gid != "20" || u.HomeDir != home {
		t.Errorf("bad account: %+v", u)
	}
	if _, err := os.Stat(home); err != nil {
		t.Errorf("home: %v", err)
	}

	if err := opendirectory.SetPassword(name, password); err != nil {
		t.Fatal(err)
	}
	if err := VerifySystemPassword(name, password); err != nil {
		t.Errorf("right password: %v", err)
	}
	for _, pw := range []string{"", "wrong", password + "\x00x"} {
		if VerifySystemPassword(name, pw) == nil {
			t.Errorf("password %q accepted", pw)
		}
	}
	if VerifySystemPassword("no-such-user", password) == nil {
		t.Error("missing user accepted")
	}

	client := dialTestServer(t, name, password)
	run := func(cmd string) string {
		t.Helper()
		sess, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer sess.Close()
		out, err := sess.CombinedOutput(cmd)
		if err != nil {
			t.Errorf("%s: %v: %s", cmd, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if got := run("id -un; pwd; sudo -n id -u"); got != name+"\n"+home+"\n0" {
		t.Errorf("exec: got %q", got)
	}
	if groups := run("id -Gn"); !strings.Contains(groups, "admin") || !strings.Contains(groups, "_developer") {
		t.Errorf("groups: %s", groups)
	}

	// Interactive shell: login shell, output and exit code.
	if err := exec.Command("dscl", ".", "-create", home, "UserShell", "/bin/bash").Run(); err != nil {
		t.Fatal(err)
	}
	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	sess.Stdout = &out
	sess.Stdin = strings.NewReader("echo shell=$0 user=$(id -un) tty=$(tty)\nexit 7\n")
	if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	if err := sess.Shell(); err != nil {
		t.Fatal(err)
	}
	err = sess.Wait()
	if exit, ok := err.(*ssh.ExitError); !ok || exit.ExitStatus() != 7 {
		t.Errorf("shell exit: %v", err)
	}
	if !strings.Contains(out.String(), "shell=/bin/bash user="+name+" tty=/dev/ttys") {
		t.Errorf("shell output: %q", out.String())
	}

	// Dropping the connection must not leave the shell running.
	client2 := dialTestServer(t, name, password)
	sess2, err := client2.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	stdin, _ := sess2.StdinPipe()
	if err := sess2.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	if err := sess2.Shell(); err != nil {
		t.Fatal(err)
	}
	_, _ = stdin.Write([]byte("sleep 4321\n"))
	time.Sleep(2 * time.Second)
	if exec.Command("pgrep", "-u", name, "-f", "sleep 4321").Run() != nil {
		t.Fatal("sleep did not start")
	}
	client2.Close()
	time.Sleep(2 * time.Second)
	if left, _ := exec.Command("pgrep", "-lu", name).Output(); strings.Contains(string(left), "bash") || strings.Contains(string(left), "sleep") {
		t.Errorf("processes left after disconnect: %s", left)
	}

	// Losing the role's sudo and groups takes them away again.
	provision(authdaemon.ConnectionMetadata{SudoMode: "none", Homedir: true})
	if exec.Command("dseditgroup", "-o", "checkmember", "-m", name, "admin").Run() == nil {
		t.Error("still in admin")
	}
	if _, err := os.Stat("/etc/sudoers.d/90-pangolin-" + name); err == nil {
		t.Error("sudoers file still there")
	}
}

func dialTestServer(t *testing.T, username, password string) *ssh.Client {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(caPriv)
	store := NewCredentialStore()
	_ = store.SetCAKey(string(ssh.MarshalAuthorizedKey(ca.PublicKey())))
	go NewServer(ServerConfig{Credentials: store}).Serve(ln) //nolint:errcheck
	client, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User:            username,
		Auth:            []ssh.AuthMethod{ssh.Password(password)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}
