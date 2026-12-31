// Package relaytest has a stand-in for an exit node's TCP relay.
package relaytest

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/fosrl/newt/tcprelay"
)

// Start serves the TCP relay on a port of 127.0.0.1 until the test ends. handle gets every packet, and send answers on the same connection.
// The returned function closes all connections and stops accepting new ones.
func Start(t *testing.T, handle func(path string, packet []byte, send func([]byte))) (dialer tcprelay.Dialer, stop func()) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}

	stopped := make(chan struct{})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { <-stopped; conn.Close() }()
			go serve(conn, handle)
		}
	}()
	stop = func() {
		select {
		case <-stopped:
		default:
			close(stopped)
			ln.Close()
		}
	}
	t.Cleanup(stop)
	return tcprelay.Dialer{Port: uint16(ln.Addr().(*net.TCPAddr).Port)}, stop
}

func serve(conn net.Conn, handle func(string, []byte, func([]byte))) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	req, err := http.ReadRequest(r)
	if err != nil {
		return
	}
	if req.Header.Get("Upgrade") != "pangolin-relay" || conn.(*tls.Conn).ConnectionState().ServerName != "relay.gerbil.invalid" {
		_, _ = io.WriteString(conn, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
		return
	}
	_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: pangolin-relay\r\n\r\n")
	send := func(packet []byte) {
		_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(packet))), packet...))
	}
	var header [2]byte
	for {
		if _, err := io.ReadFull(r, header[:]); err != nil {
			return
		}
		packet := make([]byte, binary.BigEndian.Uint16(header[:]))
		if _, err := io.ReadFull(r, packet); err != nil {
			return
		}
		if len(packet) == 0 {
			send(nil)
			continue
		}
		handle(req.URL.Path, packet, send)
	}
}
