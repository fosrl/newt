//go:build !linux

package wgdevice

import "net"

func forceBuffers(*net.UDPConn) {}
