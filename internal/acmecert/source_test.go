package acmecert

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/acmecert/acmefake"
	"github.com/keyorixhq/keyorix/internal/config"
)

type fakeAuditor struct {
	fail atomic.Bool
	mu   sync.Mutex
	got  []Obtained
}

func (a *fakeAuditor) AuditTLSACMECertificateObtained(_ context.Context, e Obtained) error {
	if a.fail.Load() {
		return errors.New("audit sink down")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.got = append(a.got, e)
	return nil
}

func (a *fakeAuditor) records() []Obtained {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]Obtained(nil), a.got...)
}

type logBuf struct {
	mu    sync.Mutex
	lines []string
}

func (l *logBuf) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logBuf) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

func acmeConfig(dirURL, port string) *config.Config {
	cfg := &config.Config{}
	cfg.Server.HTTP = config.ServerInstanceConfig{Enabled: true, Port: port, TLS: config.TLSConfig{Enabled: true}}
	cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourceACME, Names: []string{testDomain},
		ACME: config.ACMECertConfig{DirectoryURL: dirURL, Email: "ops@keyorix.com"}}
	return cfg
}

// replica is one server: a source on its own database connection and an
// HTTPS listener serving it, as the server's listener does.
type replica struct {
	src   *Source
	addr  string
	audit *fakeAuditor
	logs  *logBuf
}

func newReplica(t *testing.T, ca *acmefake.CA, dbPath, port string, s Sealer) *replica {
	t.Helper()
	r := &replica{audit: &fakeAuditor{}, logs: &logBuf{}}
	src, err := New(acmeConfig(ca.DirectoryURL(), port), Deps{
		DB: openSQLite(t, dbPath), Sealer: s, Audit: r.audit, Replica: "replica-" + port, HTTPClient: ca.HTTPClient(), Logf: r.logs.logf,
	})
	require.NoError(t, err)
	r.src = src
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		_ = srv.Serve(tls.NewListener(ln, &tls.Config{GetCertificate: src.GetCertificate, NextProtos: src.NextProtos(), MinVersion: tls.VersionTLS12}))
	}()
	t.Cleanup(func() { _ = srv.Close() })
	r.addr = ln.Addr().String()
	return r
}

// handshake connects as a client that trusts only the fake CA.
func handshake(addr, sni string, ca *acmefake.CA) (*x509.Certificate, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{ServerName: sni, RootCAs: ca.Roots(), MinVersion: tls.VersionTLS12})
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	return conn.ConnectionState().PeerCertificates[0], nil
}

// TestSource_TLSALPN01OnPort443: with the HTTPS listener on 443 the CA
// validates TLS-ALPN-01 against that listener, the certificate is served for
// the name, verifies to the CA, and its audit record names the domain,
// notAfter and the directory host.
func TestSource_TLSALPN01OnPort443(t *testing.T) {
	clearEABEnv(t)
	ca := acmefake.New(t)
	r := newReplica(t, ca, newDBPath(t), "443", newSealer(t))
	ca.TLSALPNAddr = func(string) string { return r.addr }

	assert.Equal(t, ChallengeTLSALPN, r.src.Challenge())
	assert.Contains(t, r.src.ChallengeLine(""), "TLS-ALPN-01 on the HTTPS listener (port 443) for "+testDomain)

	require.True(t, r.src.Check(context.Background()), r.logs.text())
	assert.Equal(t, []string{"tls-alpn-01"}, ca.Validated())

	leaf, err := handshake(r.addr, testDomain, ca)
	require.NoError(t, err)
	assert.Equal(t, []string{testDomain}, leaf.DNSNames)

	recs := r.audit.records()
	require.Len(t, recs, 1, "one tls.acme_certificate_obtained record per obtained certificate")
	assert.Equal(t, []string{testDomain}, recs[0].Domains)
	assert.Equal(t, leaf.SerialNumber.Text(16), recs[0].Serial)
	assert.WithinDuration(t, leaf.NotAfter, recs[0].NotAfter, time.Second)
	assert.Equal(t, "127.0.0.1", recs[0].DirectoryHost, "the directory host, never the URL")
	assert.Contains(t, r.logs.text(), "ACME certificate in use for "+testDomain)
	assert.Contains(t, r.logs.text(), "accepting the terms of service")

	_, err = handshake(r.addr, "other.keyorix.com", ca)
	require.Error(t, err, "a name outside server.certificates.names gets no certificate")
}

// TestSource_HTTP01HelperOffPort443: with the HTTPS listener on another port
// the CA cannot reach it for TLS-ALPN-01 (no route to 443) and validates
// HTTP-01 against the port-80 helper; the helper redirects other requests
// only to the configured names.
func TestSource_HTTP01HelperOffPort443(t *testing.T) {
	clearEABEnv(t)
	ca := acmefake.New(t)
	r := newReplica(t, ca, newDBPath(t), "8443", newSealer(t))
	helper := newHTTPServer(t, r.src.HTTPHandler())
	ca.HTTP01Addr = func(string) string { return helper }

	assert.Equal(t, ChallengeHTTP01, r.src.Challenge())
	line := r.src.ChallengeLine("0.0.0.0:80")
	assert.Contains(t, line, "HTTP-01 on a helper listener at 0.0.0.0:80")
	assert.Contains(t, line, "port 8443")

	require.True(t, r.src.Check(context.Background()), r.logs.text())
	assert.Equal(t, []string{"http-01"}, ca.Validated(), "TLS-ALPN-01 had no route; HTTP-01 on the helper passed")
	_, err := handshake(r.addr, testDomain, ca)
	require.NoError(t, err)

	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest(http.MethodGet, "http://"+helper+"/login?x=1", nil)
	req.Host = testDomain
	res, err := noRedirect.Do(req)
	require.NoError(t, err)
	_ = res.Body.Close()
	assert.Equal(t, http.StatusFound, res.StatusCode)
	assert.Equal(t, "https://"+testDomain+":8443/login?x=1", res.Header.Get("Location"))

	// A path that looks like a scheme-relative URL stays a path on the configured host.
	req, _ = http.NewRequest(http.MethodGet, "http://"+helper+"//evil.example/x", nil)
	req.Host = testDomain
	res, err = noRedirect.Do(req)
	require.NoError(t, err)
	_ = res.Body.Close()
	assert.True(t, strings.HasPrefix(res.Header.Get("Location"), "https://"+testDomain+":8443/"), res.Header.Get("Location"))

	req, _ = http.NewRequest(http.MethodGet, "http://"+helper+"/", nil)
	req.Host = "evil.example"
	res, err = noRedirect.Do(req)
	require.NoError(t, err)
	_ = res.Body.Close()
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, "never redirect to a host the client chose")
}

func newHTTPServer(t *testing.T, h http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

// TestSource_ReplicasShareOneCertificate: two replicas (independent database
// connections) start at once: the CA registers one account and issues one
// certificate, both replicas serve it, and the challenge is answered by the
// replica the CA happens to reach (the token is in the shared cache).
func TestSource_ReplicasShareOneCertificate(t *testing.T) {
	clearEABEnv(t)
	ca := acmefake.New(t)
	path := newDBPath(t)
	s := newSealer(t)
	a := newReplica(t, ca, path, "443", s)
	b := newReplica(t, ca, path, "443", s)
	ca.TLSALPNAddr = func(string) string { return b.addr } // the load balancer sends the CA to b

	var wg sync.WaitGroup
	oks := make([]bool, 2)
	for i, r := range []*replica{a, b} {
		wg.Go(func() { oks[i] = r.src.Check(context.Background()) })
	}
	wg.Wait()
	require.True(t, oks[0], a.logs.text())
	require.True(t, oks[1], b.logs.text())

	require.Len(t, ca.Issued(), 1, "one certificate for the domain, not one per replica")
	accounts, _ := ca.Registrations()
	assert.Equal(t, 1, accounts, "one ACME account, not one per replica")
	la, err := handshake(a.addr, testDomain, ca)
	require.NoError(t, err)
	lb, err := handshake(b.addr, testDomain, ca)
	require.NoError(t, err)
	assert.Equal(t, la.SerialNumber, lb.SerialNumber)
	assert.Len(t, append(a.audit.records(), b.audit.records()...), 1, "one audit record for the one certificate")
}

// TestSource_EAB: a CA that requires external account binding gets one that
// verifies under the configured key id and HMAC key; without it the account
// is refused and no certificate is obtained.
func TestSource_EAB(t *testing.T) {
	clearEABEnv(t)
	ca := acmefake.New(t)
	ca.RequireEAB, ca.EABKeyID, ca.EABKey = true, testKID, []byte(testHMACMarker)

	without := newReplica(t, ca, newDBPath(t), "443", newSealer(t))
	ca.TLSALPNAddr = func(string) string { return without.addr }
	require.False(t, without.src.Check(context.Background()))
	assert.Contains(t, without.logs.text(), "externalAccountRequired")

	t.Setenv(EABKeyIDEnv, testKID)
	t.Setenv(EABHMACKeyEnv, testHMAC)
	with := newReplica(t, ca, newDBPath(t), "443", newSealer(t))
	ca.TLSALPNAddr = func(string) string { return with.addr }
	require.True(t, with.src.Check(context.Background()), with.logs.text())
	_, withEAB := ca.Registrations()
	assert.Equal(t, 1, withEAB)
	assert.NotContains(t, with.logs.text()+without.logs.text(), "HMACMARKER")
}
