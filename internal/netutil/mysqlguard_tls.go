package netutil

// mysqlguard_tls.go — keeps MySQLGuardDialer's scan running when the client
// negotiates TLS.
//
// go-sql-driver/mysql upgrades a connection by wrapping the net.Conn its DialFunc
// returned in tls.Client(conn, cfg.TLS); it has no hook to wrap the TLS connection
// itself, so a dial-time wrapper only ever sees ciphertext. The guard therefore ends
// the driver's TLS inside this process: the driver is given a TLS config that trusts
// a key generated here (MySQLGuardDialerTLS), the guard's connection answers the
// driver's handshake with a local tls.Server, and it opens its own tls.Client to the
// server with the operator's config (verification, server name, client certificates,
// versions: everything the driver would have used). The scanner then sees the
// plaintext between the two sessions, with the same sequence numbers and the same
// capability flags as the driver's conversation, because nothing else is rewritten.
//
// Wire order. On a plaintext connection the scanner judges a server packet when the
// driver reads it, after the command it answers was written; a header the server
// sends early is judged as the response to the next command, never skipped. The
// termination keeps that: server bytes are pulled from the upstream session only
// inside the driver's own Read, and only once every byte the driver wrote has been
// decrypted, scanned and forwarded (the local reader is parked on an empty buffer).
// The guard never reads ahead of the driver, so unsolicited bytes also stay on the
// socket, where the driver's liveness check (connCheck) still finds them.
//
// The driver's side of the session lives only in memory (two byte buffers), so the
// local key never protects bytes on a network; it exists because the driver insists
// on a TLS handshake. A driver given driverTLS without the dialer reaches the real
// server, fails to verify it, and does not connect.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"os"
	"sync"
	"time"
)

const (
	mysqlTermServerName = "mysql-guard.keyorix.invalid"
	mysqlTermChunk      = 16 << 10 // the largest TLS record plaintext
	mysqlTermMaxPending = 1 << 20  // driver ciphertext buffered before Write waits
)

type mysqlTermIdentity struct{ server, client *tls.Config }

// mysqlTermConfigs returns the local server config and the config handed to the
// driver. One key per process, generated on first use and never written anywhere.
func mysqlTermConfigs() (server, client *tls.Config, err error) {
	id, err := mysqlTermIdentityOnce()
	if err != nil {
		return nil, nil, err
	}
	return id.server, id.client, nil
}

var mysqlTermIdentityOnce = sync.OnceValues(func() (mysqlTermIdentity, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return mysqlTermIdentity{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return mysqlTermIdentity{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: mysqlTermServerName},
		DNSNames:     []string{mysqlTermServerName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(100, 0, 0), // lives as long as the process
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return mysqlTermIdentity{}, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return mysqlTermIdentity{}, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return mysqlTermIdentity{
		server: &tls.Config{
			Certificates:           []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}},
			MinVersion:             tls.VersionTLS13,
			SessionTicketsDisabled: true,
		},
		client: &tls.Config{RootCAs: roots, ServerName: mysqlTermServerName, MinVersion: tls.VersionTLS13},
	}, nil
})

// mysqlTLSTerm is the TLS termination of one guarded connection.
type mysqlTLSTerm struct {
	g        *mysqlGuardConn
	upstream *tls.Conn // to the server, over g.Conn, with the operator's config
	local    *tls.Conn // the driver's peer, over the in/out buffers

	mu     sync.Mutex
	cond   sync.Cond
	in     []byte // driver ciphertext the local session has not read yet
	out    []byte // local ciphertext the driver has not read yet
	parked bool   // the local reader waits for driver bytes
	ready  bool   // both handshakes are complete
	err    error  // terminal: returned once out is drained

	pull sync.Mutex // one upstream read at a time
	buf  [mysqlTermChunk]byte
}

func newMySQLTLSTerm(g *mysqlGuardConn) *mysqlTLSTerm {
	server, _, _ := mysqlTermConfigs() // non-nil: MySQLGuardDialerTLS checked it before arming g.up
	t := &mysqlTLSTerm{g: g}
	t.cond.L = &t.mu
	t.upstream = tls.Client(g.Conn, g.up)
	t.local = tls.Server(&mysqlTermPipe{t: t}, server)
	return t
}

// run completes both handshakes, then decrypts what the driver writes, scans it and
// forwards it to the server.
func (t *mysqlTLSTerm) run() {
	// The server's handshake first: its error (an unverifiable certificate, say) is
	// what the driver's own handshake reports.
	if err := t.upstream.Handshake(); err != nil {
		t.fail(err)
		_ = t.g.Conn.Close()
		return
	}
	if err := t.local.Handshake(); err != nil {
		t.fail(err)
		_ = t.g.Conn.Close()
		return
	}
	t.mu.Lock()
	t.ready = true
	t.cond.Broadcast()
	t.mu.Unlock()
	buf := make([]byte, mysqlTermChunk)
	for {
		n, err := t.local.Read(buf)
		if n > 0 {
			if t.g.scan(false, buf[:n]) != nil {
				return // scan failed the termination and closed the connection
			}
			if _, werr := t.upstream.Write(buf[:n]); werr != nil {
				t.fail(werr)
				return
			}
		}
		if err != nil {
			t.fail(err)
			return
		}
	}
}

// read is the driver's Read: ciphertext of the local session, produced on demand
// from the server's next bytes once the driver's own bytes are all forwarded.
func (t *mysqlTLSTerm) read(p []byte) (int, error) {
	t.pull.Lock()
	defer t.pull.Unlock()
	for {
		t.mu.Lock()
		for {
			if len(t.out) > 0 {
				n := copy(p, t.out)
				t.out = t.out[n:]
				if len(t.out) == 0 {
					t.out = nil
				}
				t.mu.Unlock()
				return n, nil
			}
			if t.err != nil {
				err := t.err
				t.mu.Unlock()
				return 0, err
			}
			if t.ready && t.parked && len(t.in) == 0 {
				break
			}
			if err := t.waitLocked(t.g.rdl.Load()); err != nil {
				t.mu.Unlock()
				return 0, err
			}
		}
		t.mu.Unlock()
		n, err := t.upstream.Read(t.buf[:])
		if n > 0 {
			// Withhold the whole chunk on a violation, as on a plaintext connection.
			if verr := t.g.scan(true, t.buf[:n]); verr != nil {
				return 0, verr
			}
			if _, werr := t.local.Write(t.buf[:n]); werr != nil {
				t.fail(werr)
			}
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if n == 0 {
					return 0, err // not terminal, like a timeout on the driver's own TLS
				}
			} else {
				t.fail(err)
			}
		}
	}
}

// write is the driver's Write: ciphertext for the local session.
func (t *mysqlTLSTerm) write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for {
		if t.err != nil {
			return 0, t.err
		}
		if len(t.in) < mysqlTermMaxPending {
			break
		}
		if err := t.waitLocked(t.g.wdl.Load()); err != nil {
			return 0, err
		}
	}
	t.in = append(t.in, p...)
	t.cond.Broadcast()
	return len(p), nil
}

// waitLocked waits for a state change or the deadline (UnixNano, 0: none).
func (t *mysqlTLSTerm) waitLocked(deadline int64) error {
	if deadline != 0 {
		d := time.Until(time.Unix(0, deadline))
		if d <= 0 {
			return os.ErrDeadlineExceeded
		}
		tm := time.AfterFunc(d, t.broadcast)
		defer tm.Stop()
	}
	t.cond.Wait()
	return nil
}

func (t *mysqlTLSTerm) broadcast() {
	t.mu.Lock()
	t.cond.Broadcast()
	t.mu.Unlock()
}

func (t *mysqlTLSTerm) fail(err error) {
	t.mu.Lock()
	if t.err == nil {
		t.err = err
	}
	t.cond.Broadcast()
	t.mu.Unlock()
}

// close ends both sessions; the server gets its close_notify as it would from the
// driver's own TLS.
func (t *mysqlTLSTerm) close() {
	t.fail(net.ErrClosed)
	_ = t.upstream.Close()
}

// mysqlTermPipe is the local session's transport: the driver's ciphertext in, the
// local session's ciphertext out. Writes never block (the driver reads them).
type mysqlTermPipe struct{ t *mysqlTLSTerm }

func (p *mysqlTermPipe) Read(b []byte) (int, error) {
	t := p.t
	t.mu.Lock()
	defer t.mu.Unlock()
	for len(t.in) == 0 {
		if t.err != nil {
			return 0, t.err
		}
		t.parked = true
		t.cond.Broadcast()
		t.cond.Wait()
	}
	t.parked = false
	n := copy(b, t.in)
	t.in = t.in[n:]
	if len(t.in) == 0 {
		t.in = nil
	}
	t.cond.Broadcast() // a writer may wait for room
	return n, nil
}

func (p *mysqlTermPipe) Write(b []byte) (int, error) {
	t := p.t
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.err != nil {
		return 0, t.err
	}
	t.out = append(t.out, b...)
	t.cond.Broadcast()
	return len(b), nil
}

func (p *mysqlTermPipe) Close() error {
	p.t.fail(net.ErrClosed)
	return nil
}

func (p *mysqlTermPipe) LocalAddr() net.Addr              { return p.t.g.Conn.LocalAddr() }
func (p *mysqlTermPipe) RemoteAddr() net.Addr             { return p.t.g.Conn.RemoteAddr() }
func (p *mysqlTermPipe) SetDeadline(time.Time) error      { return nil }
func (p *mysqlTermPipe) SetReadDeadline(time.Time) error  { return nil }
func (p *mysqlTermPipe) SetWriteDeadline(time.Time) error { return nil }
