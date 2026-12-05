// Package acmecert is the server's certificate source for
// server.certificates.source: acme (ADR-126 2.6, PR-11): the built-in autocert
// with a configurable ACME directory, e-mail and external account binding, a
// database-backed cache shared by the replicas, the TLS-ALPN-01 or HTTP-01
// challenge, and the audit record of every obtained certificate.
//
// What it fails closed on (ADR-126 2.14, acme row):
//   - never a self-signed or any other fallback certificate: a name without an
//     ACME certificate fails the TLS handshake, loudly logged and retried;
//   - a certificate is served only after its tls.acme_certificate_obtained
//     audit record is committed (the private-ca rule, decision 8, applied to
//     acme: an obtained certificate is a new server identity, and the audit
//     chain must not miss one); a failed audit write fails that handshake,
//     and during a renewal keeps the cached certificate;
//   - a failed renewal keeps the cached certificate (autocert) and is logged
//     every hour until it succeeds.
//
// The start-up refusals (air-gapped build with a public directory, no
// domain, a domain not in names) are config validation: internal/config.
package acmecert

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/sync/singleflight"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/localca"
)

// Renewal timing: autocert's default, a third of the certificate's lifetime
// before its expiry and at most 30 days (renewThreshold): 30 days for a
// 90-day certificate, the private-ca margin, so an audit or CA outage has a
// month before it is a TLS outage; 8 hours for a 24-hour one. Manager.
// RenewBefore stays 0: autocert caps a set value at 30 days but never at the
// lifetime, so a fixed 30 days renews a shorter-lived certificate in a loop.

// overdueAfter is how long past the start of the renewal window a renewal may
// take before it is reported as overdue: autocert's first attempt plus a
// retry (it retries a failed renewal every 30 to 60 minutes).
const overdueAfter = 2 * time.Hour

// Challenge types (RFC 8555, RFC 8737).
const (
	ChallengeTLSALPN = "tls-alpn-01"
	ChallengeHTTP01  = "http-01"
)

// Obtained is the content of the tls.acme_certificate_obtained audit record.
type Obtained struct {
	Domains       []string
	Serial        string
	Fingerprint   string
	NotAfter      time.Time
	DirectoryHost string
	Replica       string
}

// Auditor records obtained certificates. An error means the record was not
// committed: the certificate is then neither stored nor served.
type Auditor interface {
	AuditTLSACMECertificateObtained(ctx context.Context, e Obtained) error
}

// Deps are the source's collaborators.
type Deps struct {
	DB      *gorm.DB
	Sealer  Sealer
	Audit   Auditor
	Replica string
	// HTTPClient talks to the ACME directory; nil = the default client (the
	// system roots: an internal ACME CA's root must be trusted by the host).
	HTTPClient *http.Client
	// Logf is where the source reports; nil = log.Printf.
	Logf func(format string, args ...any)
}

// Source serves the ACME certificate on both listeners.
type Source struct {
	m         *autocert.Manager
	cache     *Cache
	domains   []string
	dirHost   string
	challenge string
	httpPort  string
	audit     Auditor
	replica   string
	logf      func(string, ...any)
	now       func() time.Time

	mu          sync.Mutex
	audited     map[string]bool // sha256 of leaf DER
	reported    map[string]bool
	auditFlight singleflight.Group
}

// New builds the source from server.certificates (source acme). It reads the
// external account binding now, so a missing or malformed one refuses the
// start rather than the first order.
func New(cfg *config.Config, d Deps) (*Source, error) {
	certs := cfg.Server.Certificates
	if certs.Source != config.CertSourceACME {
		return nil, fmt.Errorf("server.certificates.source is %q, not acme", certs.Source)
	}
	if d.DB == nil || d.Sealer == nil || d.Audit == nil {
		return nil, errors.New("the ACME source needs the database, the encryption key and the audit log: is encryption enabled?")
	}
	names, err := localca.ParseNames(certs.Names)
	if err != nil {
		return nil, fmt.Errorf("server.certificates.names: %w", err)
	}
	domains := names.DNS()
	if len(domains) == 0 {
		return nil, errors.New("server.certificates.names lists no domain to obtain an ACME certificate for")
	}
	eab, err := LoadEAB(certs.ACME)
	if err != nil {
		return nil, err
	}
	dirURL := DirectoryURLOf(certs.ACME)
	s := &Source{
		domains: domains, dirHost: certs.ACME.ACMEDirectoryHost(), httpPort: cfg.Server.HTTP.Port,
		audit: d.Audit, replica: d.Replica, logf: d.Logf, now: time.Now,
		audited: map[string]bool{}, reported: map[string]bool{},
	}
	if s.logf == nil {
		s.logf = log.Printf
	}
	s.cache = &Cache{
		DB: d.DB, Sealer: d.Sealer, DirectoryID: DirectoryID(dirURL), DirectoryHost: s.dirHost,
		OnObtained: s.auditObtained, OnLoaded: s.markLoaded, Logf: s.logf,
	}
	s.cache.init() // before the listeners and Run share it
	s.m = &autocert.Manager{
		Prompt:                 s.acceptTOS,
		Cache:                  s.cache,
		HostPolicy:             autocert.HostWhitelist(domains...),
		Email:                  certs.ACME.Email,
		ExternalAccountBinding: eab,
		Client:                 &acme.Client{DirectoryURL: dirURL, HTTPClient: d.HTTPClient, UserAgent: "keyorix-server"},
	}
	s.challenge = ChallengeFor(s.httpPort)
	return s, nil
}

// ChallengeFor is the challenge the CA validates for an HTTPS listener on
// port: TLS-ALPN-01 needs the CA to reach the listener on 443; on any other
// port the CA validates HTTP-01 on port 80 (HTTPHandler). autocert always
// offers TLS-ALPN-01 first, so the HTTPS listener keeps answering it too (it
// succeeds when the public port 443 is forwarded there).
func ChallengeFor(port string) string {
	if port == "443" {
		return ChallengeTLSALPN
	}
	return ChallengeHTTP01
}

// DirectoryURLOf is the ACME directory source acme uses: directory_url, or
// Let's Encrypt's when it is empty.
func DirectoryURLOf(a config.ACMECertConfig) string {
	if a.DirectoryURL == "" {
		return acme.LetsEncryptURL
	}
	return a.DirectoryURL
}

func (s *Source) acceptTOS(tosURL string) bool {
	s.logf("ACME: accepting the terms of service of %s (%s) for the account of this server, as source acme implies", s.dirHost, tosURL)
	return true
}

// Domains are the names the source obtains certificates for.
func (s *Source) Domains() []string { return slices.Clone(s.domains) }

// DirectoryHost names the ACME directory (never the full URL).
func (s *Source) DirectoryHost() string { return s.dirHost }

// Challenge is the challenge type the CA is expected to validate.
func (s *Source) Challenge() string { return s.challenge }

// ChallengeLine is the start-up log line saying which challenge is active.
func (s *Source) ChallengeLine(http01Addr string) string {
	if s.challenge == ChallengeTLSALPN {
		return fmt.Sprintf("ACME challenge: TLS-ALPN-01 on the HTTPS listener (port 443) for %s; directory %s", strings.Join(s.domains, ", "), s.dirHost)
	}
	return fmt.Sprintf("ACME challenge: HTTP-01 on a helper listener at %s (the HTTPS listener is on port %s, which the CA does not try for TLS-ALPN-01); "+
		"it answers only /.well-known/acme-challenge/ and redirects the rest to https. %s must reach port 80 of this host. "+
		"autocert tries TLS-ALPN-01 on the public port 443 first, so expect one failed validation per order unless that port is forwarded to this listener; directory %s",
		http01Addr, s.httpPort, strings.Join(s.domains, ", "), s.dirHost)
}

// NextProtos is the listener's ALPN list: HTTP/2, HTTP/1.1 and acme-tls/1.
func (s *Source) NextProtos() []string { return []string{"h2", "http/1.1", acme.ALPNProto} }

// HTTPHandler answers HTTP-01 challenges; anything else is redirected to the
// HTTPS listener (the port it is really on). It also switches autocert to
// try HTTP-01 after TLS-ALPN-01.
func (s *Source) HTTPHandler() http.Handler {
	return s.m.HTTPHandler(http.HandlerFunc(s.redirect))
}

func (s *Source) redirect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Use HTTPS", http.StatusBadRequest)
		return
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if !slices.Contains(s.domains, strings.ToLower(host)) {
		// Only the configured names: never redirect to a Host the client chose.
		http.Error(w, "Use HTTPS", http.StatusBadRequest)
		return
	}
	target := "https://" + host
	if s.httpPort != "443" {
		target += ":" + s.httpPort
	}
	// #nosec G710 -- the host is one of server.certificates.names (checked above) and the port is the configured one; only the path comes from the request, after the host.
	http.Redirect(w, r, target+r.URL.RequestURI(), http.StatusFound) // nosemgrep: go.lang.security.injection.open-redirect.open-redirect -- the host is one of server.certificates.names (checked above), never the client's
}

// GetCertificate serves the ACME certificate for the client's name. A
// TLS-ALPN-01 challenge handshake gets autocert's challenge certificate. A
// certificate whose audit record is not committed is not served (the
// handshake fails); there is no fallback certificate.
func (s *Source) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello == nil {
		// tlsmetrics.Wrap probes with no hello when the listener is built; an
		// ACME certificate is per name, and ordering one before the listener
		// answers would fail the challenge.
		return nil, errors.New("acme: no client hello: the certificate depends on the name the client asks for")
	}
	if len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == acme.ALPNProto {
		// A challenge handshake for a name this server does not obtain a
		// certificate for has no token: refuse it before autocert looks one up
		// in the database (any client can send this hello).
		if !slices.Contains(s.domains, strings.ToLower(strings.TrimSuffix(hello.ServerName, "."))) {
			return nil, errors.New("acme: no challenge for this name")
		}
		return s.m.GetCertificate(hello)
	}
	cert, err := s.m.GetCertificate(hello)
	if err != nil {
		if d := strings.ToLower(strings.TrimSuffix(hello.ServerName, ".")); slices.Contains(s.domains, d) && !errors.Is(err, errObtainingElsewhere) {
			// An order this handshake started failed: drop its lease so another
			// replica, or the next handshake, can try at once. Not when another
			// replica holds it, and never for a name outside names (no query).
			s.cache.ReleaseLeasesOf(context.WithoutCancel(helloContext(hello)), d)
		}
		return nil, err
	}
	if cert.Leaf == nil {
		if cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return nil, err
		}
	}
	if err := s.ensureAudited(helloContext(hello), cert.Leaf); err != nil {
		return nil, err
	}
	return cert, nil
}

func helloContext(hello *tls.ClientHelloInfo) context.Context {
	if ctx := hello.Context(); ctx != nil {
		return ctx
	}
	return context.Background()
}

func leafID(leaf *x509.Certificate) string {
	sum := sha256.Sum256(leaf.Raw)
	return hex.EncodeToString(sum[:])
}

func (s *Source) isAudited(leaf *x509.Certificate) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.audited[leafID(leaf)]
}

// markLoaded: an entry read from the cache was written only after its audit
// record was committed (Cache.Put), by this or another replica.
func (s *Source) markLoaded(leaf *x509.Certificate) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.audited[leafID(leaf)] = true
}

// auditObtained is the cache's OnObtained: the audit record of a certificate
// autocert just obtained, committed before the certificate is stored.
// Concurrent calls for one certificate share one write (single-flight), so
// parallel first handshakes add one record, not one each, and while the audit
// log is down at most one write per certificate is in flight.
func (s *Source) auditObtained(ctx context.Context, leaf *x509.Certificate) error {
	_, err, _ := s.auditFlight.Do(leafID(leaf), func() (any, error) { return nil, s.auditOnce(ctx, leaf) })
	return err
}

func (s *Source) auditOnce(ctx context.Context, leaf *x509.Certificate) error {
	if s.isAudited(leaf) {
		return nil
	}
	e := Obtained{
		Domains: slices.Clone(leaf.DNSNames), Serial: leaf.SerialNumber.Text(16), Fingerprint: "SHA256:" + leafID(leaf),
		NotAfter: leaf.NotAfter, DirectoryHost: s.dirHost, Replica: s.replica,
	}
	if err := s.audit.AuditTLSACMECertificateObtained(ctx, e); err != nil {
		s.logf("ACME: the certificate obtained for %s (serial %s) is NOT served: its tls.acme_certificate_obtained audit record could not be written: %v. "+
			"A renewal keeps serving the cached certificate; a first certificate is retried at the next handshake", strings.Join(e.Domains, ", "), e.Serial, err)
		return fmt.Errorf("the ACME certificate for %s is not served: its audit record could not be written: %w", strings.Join(e.Domains, ", "), err)
	}
	s.mu.Lock()
	s.audited[leafID(leaf)] = true
	s.mu.Unlock()
	return nil
}

// ensureAudited serves leaf only when its audit record is committed. A
// certificate autocert obtained while the cache write failed (autocert then
// serves it anyway) gets its record here, before the first handshake.
func (s *Source) ensureAudited(ctx context.Context, leaf *x509.Certificate) error {
	if s.isAudited(leaf) {
		return nil
	}
	return s.auditObtained(ctx, leaf)
}

// probeHello is a client hello for name from a client that supports ECDSA
// (autocert then uses its ECDSA certificate, the one browsers get).
func probeHello(name string) *tls.ClientHelloInfo {
	return &tls.ClientHelloInfo{
		ServerName:        name,
		SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		SupportedCurves:   []tls.CurveID{tls.CurveP256},
		CipherSuites:      []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		SupportedVersions: []uint16{tls.VersionTLS13, tls.VersionTLS12},
	}
}

// Check obtains (first start), loads (from the shared cache) or confirms the
// certificate of every domain, and reports: once per certificate when it is
// in use; loudly on every call while a domain has none or its renewal is
// overdue. It returns false when a domain has no certificate.
func (s *Source) Check(ctx context.Context) bool {
	ok := true
	for _, d := range s.domains {
		cert, err := s.certificateFor(ctx, d)
		if err != nil {
			ok = false
			s.logf("ACME: NO CERTIFICATE for %s from %s: %v. Clients connecting to https://%s get a TLS handshake error until one is obtained; "+
				"Keyorix never serves a self-signed certificate in its place", d, s.dirHost, err, d)
			continue
		}
		leaf := cert.Leaf
		id := leafID(leaf)
		s.mu.Lock()
		first := !s.reported[id]
		s.reported[id] = true
		s.mu.Unlock()
		if first {
			s.logf("ACME certificate in use for %s: serial %s, valid until %s, from %s", strings.Join(leaf.DNSNames, ", "),
				leaf.SerialNumber.Text(16), leaf.NotAfter.UTC().Format(time.RFC3339), s.dirHost)
		}
		now := s.now()
		if renewalOverdue(leaf.NotBefore, leaf.NotAfter, now) {
			left := leaf.NotAfter.Sub(now)
			s.logf("ACME: RENEWAL OVERDUE for %s: still serving the cached certificate, which expires %s (%s left); the renewal due %s has not succeeded "+
				"and is retried every 30 to 60 minutes. Check that %s reaches this server for the %s challenge and that %s is reachable",
				d, leaf.NotAfter.UTC().Format(time.RFC3339), left.Round(time.Hour), leaf.NotAfter.Add(-renewThreshold(leaf.NotBefore, leaf.NotAfter)).UTC().Format(time.RFC3339),
				d, s.challenge, s.dirHost)
		}
	}
	return ok
}

// certificateFor is the certificate a handshake for d gets. While another
// replica holds d's lease it waits for that replica's certificate, up to the
// lease's lifetime, polling here rather than inside autocert's state lock
// (every try takes it only briefly), so the handshakes go on meanwhile.
func (s *Source) certificateFor(ctx context.Context, d string) (*tls.Certificate, error) {
	s.cache.init()
	deadline := time.Now().Add(s.cache.leaseTTL)
	for {
		cert, err := s.GetCertificate(probeHello(d))
		if !errors.Is(err, errObtainingElsewhere) || time.Now().After(deadline) {
			return cert, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(s.cache.leasePoll):
		}
	}
}

// Run calls Check once ready returns (the HTTPS listener answers, so the CA
// can validate), then every hour, or with a backoff from one minute up to 30
// while a domain has no certificate, until ctx ends.
func (s *Source) Run(ctx context.Context, ready func(context.Context) error) {
	if ready != nil {
		if err := ready(ctx); err != nil {
			s.logf("ACME: the HTTPS listener did not come up (%v): no certificate is requested", err)
			return
		}
	}
	backoff := time.Minute
	for {
		next := time.Hour
		if !s.Check(ctx) {
			next = backoff
			s.logf("ACME: retrying in %s", next)
			backoff = min(backoff*2, 30*time.Minute)
		} else {
			backoff = time.Minute
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(next):
		}
	}
}
