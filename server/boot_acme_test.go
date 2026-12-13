package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/acmecert"
	"github.com/keyorixhq/keyorix/internal/acmecert/acmefake"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/servercert"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

type acmeTestSealer struct{ aead cipher.AEAD }

func (s acmeTestSealer) Seal(pt, aad []byte) ([]byte, error) {
	n := make([]byte, s.aead.NonceSize())
	_, _ = rand.Read(n)
	return s.aead.Seal(n, n, pt, aad), nil
}

func (s acmeTestSealer) Open(ct, aad []byte) ([]byte, error) {
	n := s.aead.NonceSize()
	if len(ct) < n {
		return nil, errors.New("short")
	}
	return s.aead.Open(nil, ct[:n], ct[n:], aad)
}

type acmeTestAuditor struct {
	mu  sync.Mutex
	got []acmecert.Obtained
}

func (a *acmeTestAuditor) AuditTLSACMECertificateObtained(_ context.Context, e acmecert.Obtained) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.got = append(a.got, e)
	return nil
}

// acmeTestSource builds the ACME source against the fake CA on a fresh
// SQLite database, with cfg's listener port deciding the challenge.
func acmeTestSource(t *testing.T, ca *acmefake.CA, port string) (*acmecert.Source, *config.Config) {
	t.Helper()
	for _, v := range []string{acmecert.EABKeyIDEnv, acmecert.EABHMACKeyEnv, acmecert.EABKeyIDEnv + "_FILE", acmecert.EABHMACKeyEnv + "_FILE"} {
		t.Setenv(v, "")
	}
	cfg := &config.Config{}
	cfg.Server.HTTP = config.ServerInstanceConfig{Enabled: true, Host: "127.0.0.1", Port: port, TLS: config.TLSConfig{Enabled: true}}
	cfg.Server.GRPC = config.ServerInstanceConfig{Enabled: true, Host: "127.0.0.1", TLS: config.TLSConfig{Enabled: true}}
	cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourceACME, Names: []string{"demo.keyorix.com"},
		ACME: config.ACMECertConfig{DirectoryURL: ca.DirectoryURL()}}
	// The cache is written from several goroutines (lease, challenge token,
	// certificate); autocert drops a failed cache write, so a SQLITE_BUSY on a
	// loaded runner would leave the certificate obtained but not cached. Same
	// DSN as internal/acmecert's own tests.
	dsn := filepath.Join(t.TempDir(), "keyorix.db") + "?_foreign_keys=1&_busy_timeout=10000&_journal_mode=WAL&_txlock=immediate"
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if s, err := db.DB(); err == nil {
			_ = s.Close()
		}
	})
	if err := db.AutoMigrate(&models.ACMECacheEntry{}); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	b, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(b)
	src, err := acmecert.New(cfg, acmecert.Deps{DB: db, Sealer: acmeTestSealer{aead}, Audit: &acmeTestAuditor{}, Replica: "test", HTTPClient: ca.HTTPClient()})
	if err != nil {
		t.Fatal(err)
	}
	return src, cfg
}

// Len and Reset complete lockedLogBuffer (shutdown_flush_test.go) for
// captureACMELog: the source's background Run goroutine, which serveACME
// starts, logs while the test reads.
func (b *lockedLogBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Len()
}

func (b *lockedLogBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

func captureACMELog(t *testing.T) *lockedLogBuffer {
	t.Helper()
	buf := &lockedLogBuffer{}
	orig := log.Writer()
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(orig) })
	return buf
}

// TestACME_ServerTLSConfigsServeTheSource drives the server's own listener
// configs (createHTTPTLSConfig, and the gRPC listener's certificate hook) under source acme: the
// HTTPS config offers acme-tls/1 so the CA validates TLS-ALPN-01 against it,
// and both listeners then serve the one ACME certificate (ADR-126 2.6: ACME on
// gRPC only when the same source feeds both listeners).
func TestACME_ServerTLSConfigsServeTheSource(t *testing.T) {
	ca := acmefake.New(t)
	src, cfg := acmeTestSource(t, ca, "443")
	servercert.UseACME(src.GetCertificate)
	t.Cleanup(func() { servercert.UseACME(nil) })

	httpTLS, err := createHTTPTLSConfig(cfg, servercert.Events{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(httpTLS.NextProtos, acme.ALPNProto) {
		t.Fatalf("the HTTPS listener does not offer %s: NextProtos %v", acme.ALPNProto, httpTLS.NextProtos)
	}
	// The gRPC listener's certificate hook, as server/grpc's createGRPCTLSConfig takes it.
	grpcGet, err := servercert.ListenerCertificate(cfg, cfg.Server.GRPC, "gRPC", servercert.Events{})
	if err != nil {
		t.Fatal(err)
	}
	grpcTLS := &tls.Config{GetCertificate: grpcGet, MinVersion: tls.VersionTLS12}

	addrs := map[string]string{}
	for name, tc := range map[string]*tls.Config{"https": httpTLS, "grpc": grpcTLS} {
		ln, err := tls.Listen("tcp", "127.0.0.1:0", tc)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() { _ = c.(*tls.Conn).Handshake(); _ = c.Close() }()
			}
		}()
		addrs[name] = ln.Addr().String()
	}
	ca.TLSALPNAddr = func(string) string { return addrs["https"] }

	if !src.Check(context.Background()) {
		t.Fatal("no certificate was obtained through the server's HTTPS listener config")
	}
	if got := ca.Validated(); len(got) != 1 || got[0] != "tls-alpn-01" {
		t.Fatalf("validated challenges %v, want [tls-alpn-01]", got)
	}
	var serials []string
	for _, name := range []string{"https", "grpc"} {
		conn, err := tls.Dial("tcp", addrs[name], &tls.Config{ServerName: "demo.keyorix.com", RootCAs: ca.Roots(), MinVersion: tls.VersionTLS12})
		if err != nil {
			t.Fatalf("%s listener: %v", name, err)
		}
		serials = append(serials, conn.ConnectionState().PeerCertificates[0].SerialNumber.String())
		_ = conn.Close()
	}
	if serials[0] != serials[1] {
		t.Fatalf("the listeners serve different certificates: %v", serials)
	}
}

// TestServeACME_HTTP01Helper: off port 443 the server binds the HTTP-01
// helper and the start-up log says which challenge is active and where.
func TestServeACME_HTTP01Helper(t *testing.T) {
	ca := acmefake.New(t)
	src, cfg := acmeTestSource(t, ca, "8443")
	t.Cleanup(func() { servercert.UseACME(nil) })
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(free.Addr().String())
	_ = free.Close()
	orig := acmeHTTP01Port
	acmeHTTP01Port = port
	t.Cleanup(func() { acmeHTTP01Port = orig })
	logs := captureACMELog(t)

	ctx := t.Context()
	if err := serveACME(ctx, cfg, src); err != nil {
		t.Fatal(err)
	}
	helper := net.JoinHostPort("127.0.0.1", port)
	if !strings.Contains(logs.String(), "ACME challenge: HTTP-01 on a helper listener at "+helper) {
		t.Fatalf("start-up log does not name the active challenge: %q", logs.String())
	}
	req, _ := http.NewRequest(http.MethodGet, "http://"+helper+"/", nil)
	req.Host = "demo.keyorix.com"
	cl := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := cl.Do(req)
	if err != nil {
		t.Fatalf("the HTTP-01 helper does not answer: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "https://demo.keyorix.com:8443/" {
		t.Fatalf("helper answered %d %q", res.StatusCode, res.Header.Get("Location"))
	}

	// A second server on the same host cannot bind the helper: refused with the fix.
	src2, _ := acmeTestSource(t, ca, "8443")
	err = serveACME(ctx, cfg, src2)
	if err == nil || !strings.Contains(err.Error(), "HTTP-01 helper cannot listen") || !strings.Contains(err.Error(), "server.http.port to 443") {
		t.Fatalf("helper bind failure: err = %v", err)
	}
}

// TestServeACME_TLSALPNLogLine: on port 443 there is no helper and the log
// names TLS-ALPN-01 on the HTTPS listener.
func TestServeACME_TLSALPNLogLine(t *testing.T) {
	ca := acmefake.New(t)
	src, cfg := acmeTestSource(t, ca, "443")
	t.Cleanup(func() { servercert.UseACME(nil) })
	logs := captureACMELog(t)
	ctx := t.Context()
	if err := serveACME(ctx, cfg, src); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "ACME challenge: TLS-ALPN-01 on the HTTPS listener (port 443) for demo.keyorix.com") {
		t.Fatalf("start-up log: %q", logs.String())
	}
}

// TestRunACME_NeedsEncryption: the cache holds the account and certificate
// keys encrypted under the DEK; without encryption source acme refuses.
func TestRunACME_NeedsEncryption(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourceACME, Names: []string{"demo.keyorix.com"}}
	err := runACME(context.Background(), cfg, &acmeTestAuditor{}, nil)
	if err == nil || !strings.Contains(err.Error(), "needs encryption enabled") {
		t.Fatalf("err = %v", err)
	}
}
