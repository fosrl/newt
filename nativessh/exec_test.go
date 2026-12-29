//go:build !windows

package nativessh

import (
	"bytes"
	"errors"
	"io"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestRunWithStdinReturnsWhileStdinIsOpen(t *testing.T) {
	stdin, w := io.Pipe()
	defer w.Close()

	done := make(chan error, 1)
	go func() { done <- runWithStdin(exec.Command("/bin/sh", "-c", "exit 3"), stdin) }()

	select {
	case err := <-done:
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 3 {
			t.Fatalf("got %v, want exit status 3", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still waiting for stdin after the command exited")
	}
}

func TestRunWithStdinPassesAllInput(t *testing.T) {
	input := strings.Repeat("0123456789abcdef", 1<<16)
	var out bytes.Buffer
	cmd := exec.Command("cat")
	cmd.Stdout = &out
	if err := runWithStdin(cmd, strings.NewReader(input)); err != nil {
		t.Fatal(err)
	}
	if out.String() != input {
		t.Fatalf("got %d bytes back, want %d", out.Len(), len(input))
	}
}
