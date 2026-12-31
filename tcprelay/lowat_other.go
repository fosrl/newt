//go:build !linux && !darwin

package tcprelay

import "syscall"

func limitUnsent(syscall.RawConn, int) {}
