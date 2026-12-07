package netutil

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql/driver"
	"errors"
	"io"
	"math/big"
	mrand "math/rand" // nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used -- seeded, reproducible test-input generator, not a secret
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

// myTestServerTLS is the scripted server's TLS identity: self-signed for "hostile.test",
// so a client either skips verification or trusts myTestServerCert explicitly.
var myTestServerTLS = sync.OnceValues(func() (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "hostile.test"},
		DNSNames:     []string{"hostile.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}, nil
})

// myListenServe serves myServeOpts on loopback TCP and returns a dial function for it.
// Tests where a client rejects the server's certificate use it instead of net.Pipe:
// the client writes its alert while the server may still be writing its flight, which
// needs a buffered transport.
func myListenServe(t *testing.T, o myServerOpts) func(ctx context.Context, network, addr string) (net.Conn, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback listener (environment): %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go myServeOpts(c, o, nil)
		}
	}()
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
	}
}

func myServerTLS(t *testing.T) *tls.Config {
	t.Helper()
	cfg, err := myTestServerTLS()
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// TestMySQLGuardTLSAgreesWithDriver is TestMySQLGuardAgreesWithDriver over TLS
// (tls=skip-verify, the setting an interceptor exploits most easily): the same harmful
// replies, served inside the TLS session, first misbehave in the unguarded pinned
// driver and are then refused through MySQLGuardDialerTLS. Before the guard terminated
// TLS it stepped aside after the SSLRequest and every one of these reached the driver.
func TestMySQLGuardTLSAgreesWithDriver(t *testing.T) {
	cnt5M := []byte{0xfd, 0x20, 0x4e, 0x4c}
	cnt2e62 := myLenEnc(1 << 62)
	harmful := []struct {
		name     string
		maria    bool
		textOnly bool
		reply    [][]byte
	}{
		{"3-byte count", false, false, [][]byte{cnt5M}},
		{"8-byte count", false, false, [][]byte{cnt2e62}},
		{"more results then 3-byte count", false, true, [][]byte{myOKPkt(0x0008), cnt5M}},
		{"0xfe alone", false, false, [][]byte{{0xfe}}},
		{"short 0xfe", false, false, [][]byte{{0xfe, 1, 0, 0, 0}}},
		{"mariadb count without metadata flag", true, false, [][]byte{{0x01}}},
	}
	srv := myServerTLS(t)
	for _, tc := range harmful {
		for _, shape := range myQueryShapes {
			t.Run(tc.name+"/"+shape, func(t *testing.T) {
				o := myServerOpts{maria: tc.maria, tls: srv}
				r := myRunDriverOpts(t, false, o, shape, tc.reply)
				if want, skip := myCalibrationWant(tc.name, !tc.textOnly || shape != "prepared"); !skip && r.harmful() != want {
					t.Fatalf("calibration: unguarded driver over TLS harmful=%v (panic %v, %d MiB, err %v), want %v", r.harmful(), r.panicked, r.allocMiB, r.err, want)
				}
				r = myRunDriverOpts(t, true, o, shape, tc.reply)
				if r.harmful() {
					t.Fatalf("through the guard over TLS: panic %v, allocated %d MiB", r.panicked, r.allocMiB)
				}
				if !r.rejected {
					t.Fatalf("the guard did not refuse the reply inside TLS (err %v)", r.err)
				}
			})
		}
	}

	// Random heads inside TLS: whatever the guard passes leaves the driver unharmed.
	rng := mrand.New(mrand.NewSource(13))
	heads := []byte{0, 1, 0xfb, 0xfc, 0xfd, 0xfe, 0xff}
	pass := 0
	for i := range 40 {
		var reply [][]byte
		if rng.Intn(2) == 0 {
			reply = append(reply, myOKPkt(uint16(rng.Intn(16))))
		}
		c := myLenEnc([]uint64{1, 250, 65535, 65537, 1 << 24}[rng.Intn(5)])
		pl := append([]byte{heads[rng.Intn(len(heads))]}, c...)
		reply = append(reply, pl[:1+rng.Intn(len(pl))])
		shape := myQueryShapes[rng.Intn(len(myQueryShapes))]
		r := myRunDriverOpts(t, true, myServerOpts{maria: rng.Intn(3) == 0, tls: srv}, shape, reply)
		if r.harmful() {
			t.Fatalf("case %d (%s, reply %x): through the guard over TLS the driver panicked (%v) or allocated %d MiB", i, shape, reply, r.panicked, r.allocMiB)
		}
		if !r.rejected {
			pass++
		}
	}
	if pass == 0 {
		t.Fatal("the guard refused every random reply over TLS: the property was never exercised on an accepted one")
	}
}

// An oversized header the server sends inside TLS before the client's command is
// judged as the response to that command, as on a plaintext connection: the guard
// pulls server bytes only inside the driver's own read, after the command went out.
func TestMySQLGuardTLSEarlyHeaderIsArmed(t *testing.T) {
	// The query itself gets no reply: the early header is the only thing the server
	// sends after the command, so it is what the driver reads as the response.
	o := myServerOpts{tls: myServerTLS(t), early: []byte{0xfd, 0x20, 0x4e, 0x4c}}
	r := myRunDriverOpts(t, false, o, "text", nil)
	if !r.harmful() {
		t.Fatalf("calibration: an early header must reach the unguarded driver as the response (err %v)", r.err)
	}
	r = myRunDriverOpts(t, true, o, "text", nil)
	if r.harmful() || !r.rejected {
		t.Fatalf("early header through the guard over TLS: harmful=%v rejected=%v err=%v", r.harmful(), r.rejected, r.err)
	}
}

// myColumnDef is a text-protocol column definition for a VAR_STRING column.
func myColumnDef(name string) []byte {
	b := []byte{3, 'd', 'e', 'f', 0, 0, 0, byte(len(name))}
	b = append(b, name...)
	return append(b, 0, 0x0c, 0x21, 0, 0x40, 0, 0, 0, 0xfd, 0, 0, 0, 0, 0)
}

// A benign session keeps working through the termination: handshake, a query whose
// rows reach the caller intact, and the connection closed cleanly.
func TestMySQLGuardTLSBenignQuery(t *testing.T) {
	eof := []byte{0xfe, 0, 0, 2, 0}
	reply := [][]byte{{1}, myColumnDef("x"), eof, {5, 'h', 'e', 'l', 'l', 'o'}, eof}
	srv := myServerTLS(t)
	dial := func(context.Context, string, string) (net.Conn, error) {
		cli, s := net.Pipe()
		go myServeOpts(s, myServerOpts{tls: srv}, reply)
		return cli, nil
	}
	cfg := mysql.NewConfig()
	cfg.User, cfg.Net, cfg.Addr = "root", "tcp", "fake:3306"
	cfg.ReadTimeout, cfg.WriteTimeout = 5*time.Second, 5*time.Second
	log := &myLogSink{}
	cfg.Logger = log
	cfg.DialFunc, cfg.TLS = MySQLGuardDialerTLS(dial, &tls.Config{InsecureSkipVerify: true}, MySQLLimits{}) // #nosec G402 -- the test's own server
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := connector.Connect(ctx)
	if err != nil {
		t.Fatalf("handshake through the TLS guard: %v (driver log %q)", err, log.String())
	}
	defer func() { _ = conn.Close() }()
	if err := conn.(driver.Pinger).Ping(ctx); err != nil {
		t.Fatalf("ping: %v", err)
	}
	rows, err := conn.(driver.QueryerContext).QueryContext(ctx, "SELECT x", nil)
	if err != nil {
		t.Fatalf("query: %v (driver log %q)", err, log.String())
	}
	dest := make([]driver.Value, 1)
	if err := rows.Next(dest); err != nil {
		t.Fatalf("row: %v", err)
	}
	if got, _ := dest[0].([]byte); string(got) != "hello" {
		t.Fatalf("row value %q, want %q", dest[0], "hello")
	}
	if err := rows.Next(dest); !errors.Is(err, io.EOF) {
		t.Fatalf("after the only row: %v, want io.EOF", err)
	}
	_ = rows.Close()
}

// The guard verifies the server with the config the driver would have used: a
// verifying config refuses the self-signed server, one that trusts it connects.
func TestMySQLGuardTLSVerifiesServerWithUpstreamConfig(t *testing.T) {
	srv := myServerTLS(t)
	leaf, err := x509.ParseCertificate(srv.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	trusted := x509.NewCertPool()
	trusted.AddCert(leaf)
	dial := myListenServe(t, myServerOpts{tls: srv})
	connect := func(up *tls.Config) error {
		cfg := mysql.NewConfig()
		cfg.User, cfg.Net, cfg.Addr = "root", "tcp", "hostile.test:3306"
		cfg.Logger = &myLogSink{}
		cfg.DialFunc, cfg.TLS = MySQLGuardDialerTLS(dial, up, MySQLLimits{})
		connector, err := mysql.NewConnector(cfg)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := connector.Connect(ctx)
		if err == nil {
			_ = conn.Close()
		}
		return err
	}
	err = connect(&tls.Config{ServerName: "hostile.test", RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS12})
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) && (err == nil || !strings.Contains(err.Error(), "certificate")) {
		t.Fatalf("untrusted server certificate: err = %v, want the verification error", err)
	}
	if err := connect(&tls.Config{ServerName: "hostile.test", RootCAs: trusted, MinVersion: tls.VersionTLS12}); err != nil {
		t.Fatalf("trusted server certificate: %v", err)
	}
}

// The driver-side config trusts only the process's own key: handed to the driver
// without the guard's dialer, it cannot complete a handshake with a real server.
func TestMySQLGuardTLSDriverConfigAloneFails(t *testing.T) {
	srv := myServerTLS(t)
	_, driverTLS := MySQLGuardDialerTLS(nil, &tls.Config{InsecureSkipVerify: true}, MySQLLimits{}) // #nosec G402 -- the test's own server
	cfg := mysql.NewConfig()
	cfg.User, cfg.Net, cfg.Addr = "root", "tcp", "fake:3306"
	cfg.Logger = &myLogSink{}
	cfg.TLS = driverTLS
	cfg.DialFunc = myListenServe(t, myServerOpts{tls: srv})
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := connector.Connect(ctx)
	if err == nil {
		_ = conn.Close()
		t.Fatal("the driver-side config connected to a server that does not hold the guard's key")
	}
	if !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("err = %v, want a certificate verification error", err)
	}
}

// tls=preferred against a server that does not offer TLS stays a guarded plaintext
// connection; against one that does, the guard terminates TLS.
func TestMySQLGuardTLSPreferred(t *testing.T) {
	for _, offer := range []bool{false, true} {
		o := myServerOpts{}
		if offer {
			o.tls = myServerTLS(t)
		}
		dial := func(context.Context, string, string) (net.Conn, error) {
			cli, s := net.Pipe()
			go myServeOpts(s, o, [][]byte{{0xfd, 0x20, 0x4e, 0x4c}})
			return cli, nil
		}
		cfg, err := mysql.ParseDSN("root@tcp(fake:3306)/db?tls=preferred")
		if err != nil {
			t.Fatal(err)
		}
		log := &myLogSink{}
		cfg.Logger = log
		cfg.DialFunc, cfg.TLS = MySQLGuardDialerTLS(dial, cfg.TLS, MySQLLimits{})
		connector, err := mysql.NewConnector(cfg)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		conn, err := connector.Connect(ctx)
		if err != nil {
			cancel()
			t.Fatalf("offer=%v: handshake: %v", offer, err)
		}
		_, err = conn.(driver.QueryerContext).QueryContext(ctx, "SELECT 1", nil)
		_ = conn.Close()
		cancel()
		if err == nil || !strings.Contains(log.String(), ErrMySQLLimit.Error()) {
			t.Fatalf("offer=%v: oversized header not refused (err %v, log %q)", offer, err, log.String())
		}
	}
}

// A connection from MySQLGuardDialer has no TLS config for the server side: it refuses
// the SSLRequest instead of passing ciphertext through unscanned.
func TestMySQLGuardDialerRefusesTLSItCannotTerminate(t *testing.T) {
	c, s := pipeGuard(t)
	go func() { _, _ = io.Copy(io.Discard, s) }()
	if _, err := c.Write(myResponse(0x820d|0x800, 32).data); !errors.Is(err, ErrMySQLLimit) {
		t.Fatalf("SSLRequest without a TLS upstream: err = %v, want ErrMySQLLimit", err)
	}
	if _, err := c.Read(make([]byte, 8)); !errors.Is(err, ErrMySQLLimit) {
		t.Fatalf("refusal must be sticky, got %v", err)
	}
}

// Inside a terminated session the scanner reads the handshake response at sequence 2:
// a compression request there is refused, and so is a second SSLRequest.
func TestMySQLScannerResumedAfterTLS(t *testing.T) {
	resumed := func() *mysqlScanner {
		sc := newMySQLScanner(MySQLLimits{})
		if err := sc.feed(true, myGreeting().data); err != nil {
			t.Fatal(err)
		}
		if err := sc.feed(false, myResponse(0x820d|0x800, 32).data); err != nil || !sc.sealed {
			t.Fatalf("SSLRequest: err %v sealed %v", err, sc.sealed)
		}
		sc.resumeAfterTLS()
		return sc
	}
	resp := func(caps uint32, plen int) []byte {
		pl := make([]byte, plen)
		pl[0], pl[1], pl[2], pl[3] = byte(caps), byte(caps>>8), byte(caps>>16), byte(caps>>24)
		return myPkt(2, pl)
	}
	if err := resumed().feed(false, resp(0x820d|0x800|0x20, 40)); !errors.Is(err, ErrMySQLLimit) {
		t.Fatalf("compression inside TLS: %v, want ErrMySQLLimit", err)
	}
	if err := resumed().feed(false, resp(0x820d|0x800, 32)); !errors.Is(err, ErrMySQLLimit) {
		t.Fatalf("SSLRequest inside TLS: %v, want ErrMySQLLimit", err)
	}
	sc := resumed()
	for _, e := range []myEv{{false, resp(0x820d|0x800, 40)}, myOK(3), myCmd(), myHeader(5_000_000)} {
		if err := sc.feed(e.server, e.data); err != nil {
			if !errors.Is(err, ErrMySQLLimit) || !e.server {
				t.Fatalf("unexpected %v", err)
			}
			return
		}
	}
	t.Fatal("oversized header inside TLS was not refused")
}
