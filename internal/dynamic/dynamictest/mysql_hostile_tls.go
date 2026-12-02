package dynamictest

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// ServeMySQLHostileTLS starts a loopback server that offers TLS (self-signed: connect
// with tls=skip-verify), completes the handshake inside it, answers pings and prepares
// like a real server, and answers the first query or statement execution with hostile
// (raw payloads, sent as sequence 1, 2, ...). It is the TLS counterpart of the
// plaintext fakes behind TestOpenMySQLRejectsHostileColumnCount and
// TestMySQLRotateRejectsHostileColumnCount: the connection gets as far as a real
// query, so a column count reaches the code that sizes an allocation from it.
//
// handshakes counts completed TLS handshakes, so a test can assert that its case went
// through TLS. Each connection is dropped after 10 s.
func ServeMySQLHostileTLS(t testing.TB, hostile ...[]byte) (addr string, handshakes *atomic.Int32) {
	t.Helper()
	cfg := selfSignedTLS(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback listener (environment): %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	handshakes = new(atomic.Int32)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				serveMySQLHostileTLS(c, cfg, hostile, handshakes)
			}()
		}
	}()
	return ln.Addr().String(), handshakes
}

func serveMySQLHostileTLS(c net.Conn, cfg *tls.Config, hostile [][]byte, handshakes *atomic.Int32) {
	if _, err := c.Write(tlsGreeting()); err != nil {
		return
	}
	if readMyPacket(c) != nil { // SSLRequest, still plaintext
		return
	}
	sc := tls.Server(c, cfg)
	if sc.Handshake() != nil {
		return
	}
	handshakes.Add(1)
	r := bufio.NewReader(sc)
	if readMyPacket(r) != nil { // handshake response, seq 2
		return
	}
	ok := []byte{0, 0, 0, 2, 0, 0, 0}
	if _, err := sc.Write(myPacket(3, ok)); err != nil {
		return
	}
	paramDef := []byte{3, 'd', 'e', 'f', 0, 0, 0, 1, '?', 0, 0x0c, 0x3f, 0x00, 0x0a, 0x00, 0x00, 0x00, 0xfd, 0x00, 0x00, 0x00}
	prepareOK := []byte{0x00, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0} // stmt id 1, 0 columns, 1 param
	for {
		p, err := readMyCommand(r)
		if err != nil || len(p) == 0 {
			return
		}
		switch p[0] {
		case 0x0e: // COM_PING
			_, _ = sc.Write(myPacket(1, ok))
		case 0x16: // COM_STMT_PREPARE
			_, _ = sc.Write(append(append(myPacket(1, prepareOK), myPacket(2, paramDef)...), myPacket(3, []byte{0xfe, 0, 0, 2, 0})...))
		case 0x03, 0x17: // COM_QUERY, COM_STMT_EXECUTE
			var reply []byte
			for i, pl := range hostile {
				reply = append(reply, myPacket(byte(i+1), pl)...) // #nosec G115 -- a handful of fixture packets
			}
			_, _ = sc.Write(reply)
			_, _ = io.Copy(io.Discard, r) // hold the connection until the client closes it
			return
		case 0x01: // COM_QUIT
			return
		}
	}
}

// readMyCommand reads one packet and returns its payload.
func readMyCommand(r io.Reader) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	p := make([]byte, int(h[0])|int(h[1])<<8|int(h[2])<<16)
	_, err := io.ReadFull(r, p)
	return p, err
}
