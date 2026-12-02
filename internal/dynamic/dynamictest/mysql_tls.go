package dynamictest

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// ServeMySQLTLS starts a loopback server that speaks just enough of the MySQL protocol
// to offer TLS, complete the handshake (self-signed certificate: connect with
// tls=skip-verify) and accept any credentials, then answers a hostile reply.
//
// It was written when netutil.MySQLGuardDialer stepped aside once the client asked for
// TLS; since the guard terminates TLS itself (MySQLGuardDialerTLS) the frames it refuses
// in plaintext are refused here too, and only what it passes reaches the driver.
// reply is the raw packet bytes sent in answer to every command
// after the handshake (with the sequence numbers of a plaintext conversation: the first
// reply is seq 1); when stage is "auth" it answers the handshake response instead, with
// the sequence number rewritten from 2 to 3.
//
// handshakes counts completed TLS handshakes: a test asserts it is non-zero so a case
// that never reached the TLS path cannot pass for one that did. Each connection is
// dropped after 3 s.
func ServeMySQLTLS(t testing.TB, stage string, reply []byte) (host, port string, handshakes *atomic.Int32) {
	t.Helper()
	s := ServeMySQLTLSObserved(t, stage, reply)
	return s.Host, s.Port, &s.Handshakes
}

// MySQLTLSServer is a ServeMySQLTLS server that also records how each connection ended.
type MySQLTLSServer struct {
	Host, Port string
	// Handshakes counts completed TLS handshakes.
	Handshakes atomic.Int32
	accepted   atomic.Int32
	peerClosed atomic.Int32
}

// ServeMySQLTLSObserved is ServeMySQLTLS plus close tracking. A connection counts as
// closed by the peer when the server's read after the handshake ends in EOF or a reset
// before the 3 s deadline; a connection the client leaves open until the deadline does
// not, and neither does one the server ends itself (stage "auth" answers once and hangs
// up, so only stages that keep reading can observe the client's close).
func ServeMySQLTLSObserved(t testing.TB, stage string, reply []byte) *MySQLTLSServer {
	t.Helper()
	cfg := selfSignedTLS(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback listener (environment): %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s := new(MySQLTLSServer)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.accepted.Add(1)
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				if serveMySQLTLSConn(c, cfg, stage, reply, &s.Handshakes) {
					s.peerClosed.Add(1)
				}
			}()
		}
	}()
	s.Host, s.Port, _ = net.SplitHostPort(ln.Addr().String())
	return s
}

// WaitPeerClosed waits up to d for every accepted connection to have been closed by the
// client, and returns how many were accepted and how many the client had closed.
func (s *MySQLTLSServer) WaitPeerClosed(d time.Duration) (accepted, closed int32) {
	deadline := time.Now().Add(d)
	for {
		accepted, closed = s.accepted.Load(), s.peerClosed.Load()
		if closed >= accepted || time.Now().After(deadline) {
			return accepted, closed
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func selfSignedTLS(t testing.TB) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "hostile.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
}

func myPacket(seq byte, payload []byte) []byte {
	n := len(payload)
	return append([]byte{byte(n), byte(n >> 8), byte(n >> 16), seq}, payload...) // #nosec G115 -- the 3-byte length is the wire format; fixture payloads are a few hundred bytes
}

func readMyPacket(r io.Reader) error {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return err
	}
	_, err := io.CopyN(io.Discard, r, int64(h[0])|int64(h[1])<<8|int64(h[2])<<16)
	return err
}

// tlsGreeting is a protocol-10 greeting advertising CLIENT_SSL and mysql_native_password.
func tlsGreeting() []byte {
	const caps = 0x00000001 | 0x00000004 | 0x00000200 | 0x00000800 | 0x00002000 | 0x00008000 | 0x00020000 | 0x00080000 | 0x00200000
	p := []byte{0x0a}
	p = append(p, []byte("8.0.40")...)
	p = append(p, 0, 1, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0)
	p = binary.LittleEndian.AppendUint16(p, caps&0xffff)
	p = append(p, 0x2d)
	p = binary.LittleEndian.AppendUint16(p, 2)
	p = binary.LittleEndian.AppendUint16(p, caps>>16)
	p = append(p, 21)
	p = append(p, make([]byte, 10)...)
	p = append(p, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 0)
	p = append(p, []byte("mysql_native_password")...)
	return myPacket(0, append(p, 0))
}

// serveMySQLTLSConn reports whether the client closed the connection while the server
// was waiting for its next command (see ServeMySQLTLSObserved).
func serveMySQLTLSConn(c net.Conn, cfg *tls.Config, stage string, reply []byte, handshakes *atomic.Int32) (peerClosed bool) {
	if _, err := c.Write(tlsGreeting()); err != nil {
		return false
	}
	if readMyPacket(c) != nil { // SSLRequest, still plaintext
		return false
	}
	sc := tls.Server(c, cfg)
	if sc.Handshake() != nil {
		return false
	}
	handshakes.Add(1)
	r := bufio.NewReader(sc)
	if readMyPacket(r) != nil { // handshake response, seq 2
		return false
	}
	if stage == "auth" {
		f := append([]byte(nil), reply...)
		if len(f) > 3 {
			f[3] = 3
		}
		_, _ = sc.Write(f)
		return false
	}
	if _, err := sc.Write(myPacket(3, []byte{0, 0, 0, 2, 0, 0, 0})); err != nil { // OK
		return false
	}
	for {
		if err := readMyPacket(r); err != nil {
			var ne net.Error
			return !(errors.As(err, &ne) && ne.Timeout())
		}
		if _, err := sc.Write(reply); err != nil {
			return false
		}
	}
}
