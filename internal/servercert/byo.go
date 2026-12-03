// Package servercert judges the server's own TLS certificate for ADR-126
// (docs/adr-126-tls-bootstrap.md): the byo acceptance rules of section 2.5,
// applied at start and on every hot reload through tlsreload's Validate hook,
// and the read-only inspection that `admin validate --posture` and
// `admin diagnose` print (sections 2.11 and 2.12).
//
// Every refusal is an *Error with a Reason and a Detail in plain words that
// names what to change. Nothing here logs key material or writes a file.
package servercert

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/clockcheck"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/localca"
	"github.com/keyorixhq/keyorix/internal/secretenv"
	"github.com/keyorixhq/keyorix/internal/tlsreload"
)

// Reason is the machine-readable class of a refusal; it is also the reason
// recorded in the tls.reload_rejected audit event.
type Reason string

const (
	ReasonNotBYO         Reason = "not-byo"
	ReasonNoNames        Reason = "names-missing"
	ReasonBundle         Reason = "ca-bundle"
	ReasonUnloadable     Reason = "key-mismatch-or-unreadable"
	ReasonWeakKey        Reason = "weak-key"
	ReasonNoSAN          Reason = "no-san"
	ReasonNameNotCovered Reason = "name-not-covered"
	ReasonExpired        Reason = "expired"
	ReasonNotYetValid    Reason = "not-yet-valid"
	ReasonWrongUsage     Reason = "wrong-key-usage"
	ReasonChain          Reason = "chain"
)

// RenewWarnWithin is how long before expiry a byo certificate is reported
// (start, reload, daily log line, posture deviation): ADR-126 2.5.
const RenewWarnWithin = 30 * 24 * time.Hour

// maxBundleSize bounds the CA bundle read, like tlsreload's pair files.
const maxBundleSize = 1 << 20

// Error is a refusal. Detail is a complete sentence without key material.
type Error struct {
	Reason Reason
	Detail string
	Names  []string // the configured names that are not covered, when any
}

func (e *Error) Error() string { return e.Detail }

func refuse(r Reason, format string, args ...any) *Error {
	return &Error{Reason: r, Detail: fmt.Sprintf(format, args...)}
}

// ReasonOf returns the Reason of err, or ReasonUnloadable when err is not an
// *Error (tlsreload's own load failure: a key that does not match, a damaged
// or missing file).
func ReasonOf(err error) Reason {
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Reason
	}
	return ReasonUnloadable
}

// Validator applies ADR-126 2.5 to a byo pair.
type Validator struct {
	names     localca.Names
	roots     *x509.CertPool // nil = the system roots
	rootsFrom string         // words for the trust anchors, used in refusals
	certFile  string
	buildDate string
	now       func() time.Time
}

// NewBYOValidator builds the validator for c (source byo). It reads
// ca_bundle_file once; an empty ca_bundle_file means the system roots.
// buildDate is internal/version.BuildDate, the floor of the plausible clock.
func NewBYOValidator(c config.CertificatesConfig, buildDate string) (*Validator, error) {
	if c.Source != config.CertSourceBYO {
		return nil, refuse(ReasonNotBYO, "server.certificates.source is %q, not byo", c.Source)
	}
	if len(c.Names) == 0 {
		return nil, refuse(ReasonNoNames, "source byo needs server.certificates.names: list every name and address clients use to reach this server, so the certificate can be checked against them before it is served")
	}
	names, err := localca.ParseNames(c.Names)
	if err != nil {
		return nil, fmt.Errorf("server.certificates.names: %w", err)
	}
	v := &Validator{names: names, certFile: c.BYO.CertFile, buildDate: buildDate, now: time.Now,
		rootsFrom: "this machine's system CA store (server.certificates.byo.ca_bundle_file is empty)"}
	if c.BYO.CABundleFile != "" {
		if v.roots, err = loadBundle(c.BYO.CABundleFile); err != nil {
			return nil, err
		}
		v.rootsFrom = fmt.Sprintf("the CA certificates in server.certificates.byo.ca_bundle_file (%s)", c.BYO.CABundleFile)
	}
	return v, nil
}

func loadBundle(path string) (*x509.CertPool, error) {
	f, _, err := secretenv.OpenRegular(path, 0)
	if err != nil {
		return nil, refuse(ReasonBundle, "server.certificates.byo.ca_bundle_file cannot be read: %v", err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxBundleSize+1))
	if err != nil || len(raw) > maxBundleSize {
		return nil, refuse(ReasonBundle, "server.certificates.byo.ca_bundle_file (%s) cannot be read or is larger than %d bytes", path, maxBundleSize)
	}
	pool := x509.NewCertPool()
	n := 0
	for block, rest := pem.Decode(raw); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, refuse(ReasonBundle, "server.certificates.byo.ca_bundle_file (%s) holds a certificate that cannot be read: %v", path, err)
		}
		pool.AddCert(c)
		n++
	}
	if n == 0 {
		return nil, refuse(ReasonBundle, "server.certificates.byo.ca_bundle_file (%s) holds no certificate: put your organisation's root (and intermediate) CA certificates in it as PEM, or leave it empty to use the system CA store", path)
	}
	return pool, nil
}

// Result is the judgement of one pair.
type Result struct {
	Leaf        *x509.Certificate
	Fingerprint string // localca.Fingerprint of the leaf
	// Problems are the reasons the pair must not be served, in check order.
	Problems []*Error
	// Warnings do not refuse the pair: an implausible clock (dates not judged)
	// or less than RenewWarnWithin left.
	Warnings []Warning
}

// Warning is one line that does not refuse the pair. Expiring marks the
// fewer-than-RenewWarnWithin-left line, so callers do not match on its text.
type Warning struct {
	Expiring bool
	Text     string
}

// Err is the first problem, or nil when the pair may be served.
func (r Result) Err() error {
	if len(r.Problems) == 0 {
		return nil
	}
	return r.Problems[0]
}

// Check judges a pair that already loaded (so its key matches the leaf):
// key strength, SANs against every configured name, validity window on a
// plausible clock, and the chain to the trust anchors with serverAuth.
func (v *Validator) Check(cert *tls.Certificate) Result {
	var res Result
	leaf := cert.Leaf
	if leaf == nil {
		if len(cert.Certificate) == 0 {
			res.Problems = append(res.Problems, refuse(ReasonUnloadable, "the certificate file holds no certificate"))
			return res
		}
		var err error
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			res.Problems = append(res.Problems, refuse(ReasonUnloadable, "the server certificate cannot be read: %v", err))
			return res
		}
	}
	res.Leaf, res.Fingerprint = leaf, localca.Fingerprint(leaf.Raw)
	add := func(e *Error) {
		if e != nil {
			res.Problems = append(res.Problems, e)
		}
	}

	add(checkKey(leaf))
	add(v.checkNames(leaf))

	// The validity window is judged only on a plausible clock (ADR-126 2.5,
	// decision byo-expiry-at-start): an edge device whose clock was never set
	// must still come up. The chain is then checked at the leaf's own NotBefore,
	// so signatures, usages and the anchor are still verified.
	ref := v.now()
	leafDatesRefused := false
	if ok, floor := clockcheck.Plausible(ref, v.buildDate); !ok {
		res.Warnings = append(res.Warnings, Warning{Text: clockcheck.ImplausibleMessage(ref, floor) + "; the certificate's validity dates are not checked until the clock is set"})
		ref = leaf.NotBefore
	} else {
		switch {
		case ref.Before(leaf.NotBefore):
			leafDatesRefused = true
			add(refuse(ReasonNotYetValid, "the certificate is not valid until %s but the clock reads %s: replace %s, or set the clock if it is behind",
				leaf.NotBefore.UTC().Format(time.RFC3339), ref.UTC().Format(time.RFC3339), v.certFile))
		case ref.After(leaf.NotAfter):
			leafDatesRefused = true
			add(refuse(ReasonExpired, "the certificate expired on %s (the clock reads %s): replace %s with a renewed certificate from your CA",
				leaf.NotAfter.UTC().Format(time.RFC3339), ref.UTC().Format(time.RFC3339), v.certFile))
		case leaf.NotAfter.Sub(ref) < RenewWarnWithin:
			res.Warnings = append(res.Warnings, Warning{Expiring: true, Text: ExpiryWarning(leaf.NotAfter, ref, v.certFile)})
		}
	}
	// A leaf outside its window on a plausible clock is already refused above;
	// checkChain then leaves out its own (misleading "a CA certificate ... is
	// expired") line for the same leaf.
	add(v.checkChain(leaf, cert.Certificate[1:], ref, leafDatesRefused))
	return res
}

// ExpiryWarning is the plain-words line for a byo certificate close to expiry
// (ADR-126 2.11).
func ExpiryWarning(notAfter, now time.Time, certFile string) string {
	days := int(notAfter.Sub(now).Hours() / 24)
	return fmt.Sprintf("the certificate expires in %d days (on %s) and source is byo: Keyorix cannot renew it; replace %s, it is picked up within 30 s",
		days, notAfter.UTC().Format("2006-01-02"), certFile)
}

func checkKey(leaf *x509.Certificate) *Error {
	switch k := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		if bits := k.N.BitLen(); bits < 2048 {
			return refuse(ReasonWeakKey, "the certificate has an RSA key of %d bits; at least 2048 bits are required (or use ECDSA P-256, P-384 or Ed25519)", bits)
		}
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return refuse(ReasonWeakKey, "the certificate has an ECDSA key on %s; only P-256 and P-384 are accepted (or RSA of at least 2048 bits, or Ed25519)", k.Curve.Params().Name)
		}
	case ed25519.PublicKey:
	default:
		return refuse(ReasonWeakKey, "the certificate's key type (%T) is not accepted: use RSA of at least 2048 bits, ECDSA P-256 or P-384, or Ed25519", leaf.PublicKey)
	}
	return nil
}

// checkNames requires every configured name to be covered by a SAN, the way
// Go and browser clients check it (a common name is ignored by them, so a
// certificate with no SAN is refused outright).
func (v *Validator) checkNames(leaf *x509.Certificate) *Error {
	sans := SANs(leaf)
	if len(sans) == 0 {
		return refuse(ReasonNoSAN, "the certificate has only a common name (%q) and no subject alternative names: TLS clients ignore the common name, so it would fail for everyone; get a certificate with the names in server.certificates.names as SANs",
			leaf.Subject.CommonName)
	}
	var missing []string
	for _, n := range v.names.All() {
		if leaf.VerifyHostname(n) != nil {
			missing = append(missing, n)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	e := refuse(ReasonNameNotCovered, "the certificate is for %s but server.certificates.names also lists %s: clients using that will get a name error; get a certificate that includes it, or remove it from names",
		strings.Join(sans, ", "), strings.Join(missing, ", "))
	e.Names = missing
	return e
}

func (v *Validator) checkChain(leaf *x509.Certificate, rest [][]byte, at time.Time, leafDatesRefused bool) *Error {
	inter := x509.NewCertPool()
	for _, der := range rest {
		if c, err := x509.ParseCertificate(der); err == nil {
			inter.AddCert(c)
		}
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         v.roots,
		Intermediates: inter,
		CurrentTime:   at,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return refuse(ReasonChain, "the certificate does not chain to %s: check that it was issued by that CA, and put any intermediate CA certificate in %s after the server certificate",
			v.rootsFrom, v.certFile)
	}
	if inv, ok := errors.AsType[x509.CertificateInvalidError](err); ok {
		switch inv.Reason {
		case x509.IncompatibleUsage:
			return refuse(ReasonWrongUsage, "the certificate (or a CA above it) is not allowed to be used for a TLS server: its extended key usage must include serverAuth")
		case x509.Expired:
			if leafDatesRefused && inv.Cert != nil && inv.Cert.Equal(leaf) {
				return nil
			}
			return refuse(ReasonChain, "a CA certificate in the chain (%s) is expired or not yet valid on this clock", subjectOf(inv.Cert))
		}
		return refuse(ReasonChain, "the certificate chain is not valid: %s", inv.Detail)
	}
	return refuse(ReasonChain, "the certificate chain could not be verified: %v", err)
}

func subjectOf(c *x509.Certificate) string {
	if c == nil {
		return "unknown"
	}
	return c.Subject.CommonName
}

// SANs lists a certificate's DNS and IP subject alternative names as text.
func SANs(c *x509.Certificate) []string {
	out := append([]string(nil), c.DNSNames...)
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}

// Events receives what a byo reloader accepted and refused, for the
// tls.cert_reloaded and tls.reload_rejected audit events. Either may be nil.
// They run on a handshake goroutine without the reloader's lock: keep them
// short.
type Events struct {
	Accepted func(listener, fingerprint string, notAfter time.Time)
	Rejected func(listener string, reason Reason, detail string)
}

// Auditor records the byo reload events; *core.KeyorixCore implements it.
type Auditor interface {
	AuditTLSCertReloaded(ctx context.Context, listener, fingerprint string, notAfter time.Time)
	AuditTLSReloadRejected(ctx context.Context, listener, reason, detail string)
}

// AuditEvents returns Events that record tls.cert_reloaded and
// tls.reload_rejected (ADR-126 2.13) through a, or no events when a is nil.
func AuditEvents(a Auditor) Events {
	if a == nil {
		return Events{}
	}
	return Events{
		Accepted: func(listener, fingerprint string, notAfter time.Time) {
			a.AuditTLSCertReloaded(context.Background(), listener, fingerprint, notAfter)
		},
		Rejected: func(listener string, reason Reason, detail string) {
			a.AuditTLSReloadRejected(context.Background(), listener, string(reason), detail)
		},
	}
}

// NewBYOReloader is the certificate source of a listener under source byo: the
// byo pair served through tlsreload, with every pair (at start and on each
// change) passing Validator.Check. A pair that fails refuses the start; on
// reload it is never served and the previous one stays. listener names the
// listener in logs and events ("HTTP", "gRPC").
func NewBYOReloader(c config.CertificatesConfig, buildDate, listener string, ev Events) (*tlsreload.Reloader, error) {
	v, err := NewBYOValidator(c, buildDate)
	if err != nil {
		return nil, err
	}
	opts := tlsreload.Options{
		Validate: func(cert *tls.Certificate) error {
			res := v.Check(cert)
			if err := res.Err(); err != nil {
				return err
			}
			for _, w := range res.Warnings {
				log.Printf("WARNING: %s TLS certificate %s (source byo): %s", listener, c.BYO.CertFile, w.Text)
			}
			return nil
		},
	}
	if ev.Accepted != nil {
		opts.OnAccept = func(cert *tls.Certificate) {
			leaf := cert.Leaf
			if leaf == nil {
				if l, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
					leaf = l
				}
			}
			if leaf != nil {
				ev.Accepted(listener, localca.Fingerprint(leaf.Raw), leaf.NotAfter)
			}
		}
	}
	if ev.Rejected != nil {
		opts.OnReject = func(err error) { ev.Rejected(listener, ReasonOf(err), err.Error()) }
	}
	r, err := tlsreload.NewWithOptions(c.BYO.CertFile, c.BYO.KeyFile, opts)
	if err != nil {
		return nil, fmt.Errorf("server.certificates.byo (%s): %w", c.BYO.CertFile, err)
	}
	return r, nil
}
