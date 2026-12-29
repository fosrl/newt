//go:build !windows

package nativessh

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
)

// PTYSession is a running shell process attached to a PTY.
// It implements io.ReadWriteCloser so it can be bridged to any transport.
type PTYSession struct {
	ptmx     *os.File
	cmd      *exec.Cmd
	waitOnce sync.Once
	exitCode int
}

// findShell returns the path to the best available interactive shell by
// checking preferred shells in order, falling back to /bin/sh.
func findShell() string {
	preferred := []string{"zsh", "bash", "fish", "ksh", "sh"}
	for _, name := range preferred {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	return "/bin/sh"
}

// userShell returns the login shell configured for u.
// If none is configured or the binary does not exist, it falls back to
// findShell so there is always a usable shell.
func userShell(u *user.User) string {
	if shell := loginShell(u.Username); shell != "" {
		if _, err := exec.LookPath(shell); err == nil {
			return shell
		}
	}
	return findShell()
}

// NewPTYSession spawns the best available shell in a PTY.
func NewPTYSession() (*PTYSession, error) {
	shell := findShell()
	cmd := exec.Command(shell)
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	ptmx, err := pty.Start(cmd)
	if err != nil {
		return nil, fmt.Errorf("pty start: %w", err)
	}
	return &PTYSession{ptmx: ptmx, cmd: cmd}, nil
}

// Read reads output from the PTY.
func (p *PTYSession) Read(b []byte) (int, error) {
	return p.ptmx.Read(b)
}

// Write writes input to the PTY.
func (p *PTYSession) Write(b []byte) (int, error) {
	return p.ptmx.Write(b)
}

// InputHidden reports whether the terminal is reading input in canonical
// mode with echo off, which is how sudo, passwd, ssh and similar programs
// prompt for passwords. Shell line editors and full-screen programs also turn
// echo off but run in non-canonical mode, so they are not reported. If the
// mode can't be read, input is treated as hidden so nothing sensitive is
// recorded.
func (p *PTYSession) InputHidden() bool {
	echo, canonical, err := ptyLocalModes(p.ptmx)
	if err != nil {
		return true
	}
	return !echo && canonical
}

// Resize changes the PTY window size.
func (p *PTYSession) Resize(cols, rows uint16) error {
	return pty.Setsize(p.ptmx, &pty.Winsize{Cols: cols, Rows: rows})
}

// wait waits for the child process to exit exactly once and records its exit
// code. Safe to call concurrently or multiple times.
func (p *PTYSession) wait() {
	p.waitOnce.Do(func() {
		err := p.cmd.Wait()
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				p.exitCode = exitErr.ExitCode()
				return
			}
			p.exitCode = 1
		}
	})
}

// ExitCode waits for the shell process to exit and returns its exit code.
// It is safe to call before or after Close.
func (p *PTYSession) ExitCode() int {
	p.wait()
	return p.exitCode
}

// closeTimeout is how long Close waits for the shell to exit after hanging up
// before killing it.
const closeTimeout = 5 * time.Second

// Close closes the PTY, hangs up the shell and waits for it to exit.
//
// The explicit SIGHUP matters on macOS. The PTY master there is a blocking
// descriptor, so a pending Read keeps it open after Close and the kernel
// never hangs up the shell by itself.
func (p *PTYSession) Close() error {
	err := p.ptmx.Close()
	_ = p.cmd.Process.Signal(syscall.SIGHUP) // no-op once the shell has exited
	killer := time.AfterFunc(closeTimeout, func() { _ = p.cmd.Process.Kill() })
	defer killer.Stop()
	p.wait()
	return err
}
