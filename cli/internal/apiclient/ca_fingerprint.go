// ca_fingerprint.go -- hand-written. ADR-126 2.4: the CLI's first-login trust comes only
// from an out-of-band CA fingerprint (`keyorix login --ca-fingerprint`) or a CA file;
// there is no trust-on-first-use path. This file holds the handshake that pins a CA by its
// fingerprint, the client that holds a pin, and the plain-words refusals.
//
// Nothing here sets InsecureSkipVerify. The presented chain is read from the verification
// error of a handshake against an empty root pool (Go refuses it, and the error carries the
// certificates), and the pin is accepted only after a second, fully verifying handshake
// with the candidate root as the only trust anchor.
package apiclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/cli/internal/cliout"
)

// FormatCAFingerprint is the SHA-256 of a DER certificate in the form the server's banner
// prints: "SHA256:" and colon-separated upper-case hex (internal/localca.Fingerprint).
func FormatCAFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return formatSum(sum)
}

func formatSum(sum [sha256.Size]byte) string {
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return "SHA256:" + strings.Join(parts, ":")
}

// ParseCAFingerprint reads a fingerprint as the banner prints it ("SHA256:3F:9A:...") or
// in its short form ("SHA256:3f9a..."): the "SHA256:" prefix (any case) and 64 hex digits,
// colons optional. Anything else is refused: a fingerprint is compared, never guessed.
func ParseCAFingerprint(s string) ([sha256.Size]byte, error) {
	var out [sha256.Size]byte
	prefix, rest, ok := strings.Cut(strings.TrimSpace(s), ":")
	if !ok || !strings.EqualFold(prefix, "SHA256") {
		return out, errors.New(`a CA fingerprint is "SHA256:" followed by 64 hex digits (colons between them are optional), as the server prints it`)
	}
	digits := strings.ReplaceAll(rest, ":", "")
	if len(digits) != 2*sha256.Size {
		return out, fmt.Errorf("a CA fingerprint has 64 hex digits after \"SHA256:\", this one has %d: copy it again from the server's administrator", len(digits))
	}
	if _, err := hex.Decode(out[:], []byte(digits)); err != nil {
		return out, errors.New("a CA fingerprint holds only hex digits (0-9, A-F) after \"SHA256:\": copy it again from the server's administrator")
	}
	return out, nil
}

// PresentedCAKind says what the top of a presented chain is.
type PresentedCAKind string

const (
	// PresentedRootCA: a self-signed CA certificate (a private-ca server sends its root).
	PresentedRootCA PresentedCAKind = "root-ca"
	// PresentedSelfSignedCert: one self-signed certificate that is not a CA (the server
	// certificate `keyorix-server admin init` generated before ADR-126).
	PresentedSelfSignedCert PresentedCAKind = "self-signed-certificate"
	// PresentedNoRoot: the chain stops below its root (the server did not send it).
	PresentedNoRoot PresentedCAKind = "no-root"
)

// presentedTop describes the last certificate of a presented chain.
func presentedTop(chain []*x509.Certificate) (kind PresentedCAKind, fingerprint string, top *x509.Certificate) {
	if len(chain) == 0 || chain[len(chain)-1] == nil {
		return "", "", nil
	}
	top = chain[len(chain)-1]
	switch {
	case isSelfSignedCA(top):
		kind = PresentedRootCA
	case selfSigned(top):
		kind = PresentedSelfSignedCert
	default:
		kind = PresentedNoRoot
	}
	return kind, FormatCAFingerprint(top.Raw), top
}

func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, c.RawIssuer) &&
		c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

func isSelfSignedCA(c *x509.Certificate) bool {
	return c.IsCA && c.BasicConstraintsValid && selfSigned(c)
}

// PinnedCA is a root CA accepted by its fingerprint.
type PinnedCA struct {
	Cert        *x509.Certificate
	Fingerprint string // FormatCAFingerprint form
	PEM         []byte // the root alone, as written to the pin file
}

// Pool is a root pool holding only this CA.
func (p *PinnedCA) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(p.Cert)
	return pool
}

// CAFingerprintMismatchError: no CA in the presented chain has the fingerprint given.
type CAFingerprintMismatchError struct {
	Want      string
	Presented string
	Kind      PresentedCAKind
}

func (e *CAFingerprintMismatchError) Error() string {
	seen := "no certificate"
	switch e.Kind {
	case PresentedRootCA:
		seen = "a CA with fingerprint " + e.Presented
	case PresentedSelfSignedCert:
		seen = "a self-signed certificate (not a CA) with fingerprint " + e.Presented
	case PresentedNoRoot:
		seen = "no root CA; the top certificate it sent has fingerprint " + e.Presented
	}
	return fmt.Sprintf("the server's CA does not match --ca-fingerprint: you gave %s, the server presented %s. "+
		"Nothing was trusted and no credential was sent. Next step: check the fingerprint with the server's administrator; "+
		"a mismatch nobody can explain means someone may be between you and the server", e.Want, seen)
}

// handshakeTimeout bounds each handshake FetchCAByFingerprint makes.
const handshakeTimeout = 10 * time.Second

// FetchCAByFingerprint connects to serverURL, finds in the chain the server presents the
// root CA whose SHA-256 is want, and accepts it only when a second handshake, with that root
// as the only trust anchor, verifies the server for the URL's host (Go's full verification:
// names, validity, key usage, name constraints). It refuses a fingerprint that matches no
// certificate, the server's own certificate (the pin is the root, never the leaf) or an
// intermediate, and a plain-http URL.
func FetchCAByFingerprint(ctx context.Context, serverURL string, want [sha256.Size]byte) (*PinnedCA, error) {
	u, err := url.Parse(serverURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid server URL %q", serverURL)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("--ca-fingerprint needs an https:// server URL; %s is %s", u.Host, u.Scheme)
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(host, port)

	chain, err := presentedChain(ctx, addr, host)
	if err != nil {
		return nil, err
	}
	var match *x509.Certificate
	matchIndex := -1
	for i, c := range chain {
		if c != nil && sha256.Sum256(c.Raw) == want {
			match, matchIndex = c, i
			break
		}
	}
	wantText := formatSum(want)
	if match == nil {
		kind, fp, _ := presentedTop(chain)
		return nil, &CAFingerprintMismatchError{Want: wantText, Presented: fp, Kind: kind}
	}
	// The first certificate is the server's own, even when it is a self-signed CA: pinning
	// it would pin the leaf, which every renewal replaces (ADR-126 2.4: never the leaf).
	if matchIndex == 0 || !match.IsCA {
		return nil, fmt.Errorf("the fingerprint %s is the server's own certificate, not a CA to pin: pin the CA's fingerprint "+
			"(the server prints it when it creates its CA); a server with a self-signed certificate is trusted with --ca-file <its certificate> instead", wantText)
	}
	if !isSelfSignedCA(match) {
		return nil, fmt.Errorf("the fingerprint %s is an intermediate CA, not the root: use the root CA's fingerprint, "+
			"which the server prints when it creates its CA", wantText)
	}

	pinned := &PinnedCA{
		Cert:        match,
		Fingerprint: wantText,
		PEM:         pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: match.Raw}),
	}
	if err := verifyHandshake(ctx, addr, host, pinned.Pool()); err != nil {
		return nil, fmt.Errorf("the server presented the CA %s, but its certificate does not verify under it for %s: %s. "+
			"Nothing was trusted", wantText, host, describeVerifyFailure(err, host))
	}
	return pinned, nil
}

// presentedChain returns the chain the server presents, unverified, without trusting it:
// the handshake runs against an empty root pool, which Go refuses, and the refusal carries
// the certificates. The connection never completes, so nothing is sent over it.
func presentedChain(ctx context.Context, addr, host string) ([]*x509.Certificate, error) {
	cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: x509.NewCertPool()}
	dctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: handshakeTimeout}, Config: cfg}
	conn, err := d.DialContext(dctx, "tcp", addr)
	if err == nil {
		// Unreachable with an empty pool; read the chain all the same and close.
		defer func() { _ = conn.Close() }()
		if tc, ok := conn.(*tls.Conn); ok {
			return tc.ConnectionState().PeerCertificates, nil
		}
		return nil, errors.New("not a TLS connection")
	}
	var verr *tls.CertificateVerificationError
	if errors.As(err, &verr) && len(verr.UnverifiedCertificates) > 0 {
		return verr.UnverifiedCertificates, nil
	}
	return nil, fmt.Errorf("could not read the server's certificate from %s: %w", addr, err)
}

// verifyHandshake completes a handshake trusting exactly pool, for host.
func verifyHandshake(ctx context.Context, addr, host string, pool *x509.CertPool) error {
	cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: pool}
	dctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: handshakeTimeout}, Config: cfg}
	conn, err := d.DialContext(dctx, "tcp", addr)
	if err != nil {
		return err
	}
	return conn.Close()
}

// PinnedCAChangedError: the stored credentials pin a CA and the server's chain no longer
// leads to it. ADR-126 2.4: a hard error, never an "accept anyway".
type PinnedCAChangedError struct {
	Pinned    string // fingerprint pinned at login
	Presented string // fingerprint of the top certificate the server presents now ("" if none)
	Kind      PresentedCAKind
	Err       error
}

func (e *PinnedCAChangedError) Error() string {
	now := "a chain this CLI could not read"
	if e.Presented != "" {
		now = "a CA with fingerprint " + e.Presented
		if e.Kind != PresentedRootCA {
			now = "a chain whose top certificate has fingerprint " + e.Presented
		}
	}
	return fmt.Sprintf("the server's CA changed: this is either a CA rotation or an attack. At login this CLI pinned the CA "+
		"with fingerprint %s; the server now presents %s. Nothing was sent. Next step: ask the server's administrator for "+
		"the current CA fingerprint and compare; only for a planned CA rotation, log in again with "+
		"`keyorix login --ca-fingerprint <new fingerprint>`. Otherwise do not continue: someone may be between you and the server",
		e.Pinned, now)
}

func (e *PinnedCAChangedError) Unwrap() error { return e.Err }

// NewHardenedHTTPClientWithPinnedCA is NewHardenedHTTPClientWithCAFile for a CA pinned by
// `keyorix login --ca-fingerprint`: the file must hold exactly one certificate, the one
// with fingerprint (as stored next to it), or it is refused (it was changed on disk). A
// server whose chain no longer leads to the pinned CA fails with *PinnedCAChangedError.
func NewHardenedHTTPClientWithPinnedCA(caFile, fingerprint string) (*http.Client, error) {
	ca, err := LoadPinnedCA(caFile, fingerprint)
	if err != nil {
		return nil, err
	}
	return NewHardenedHTTPClientForPin(ca)
}

// NewHardenedHTTPClientForPin is the pinned client for a CA already in memory (login uses
// it between accepting the fingerprint and saving the pin).
func NewHardenedHTTPClientForPin(ca *PinnedCA) (*http.Client, error) {
	return newHardenedHTTPClientWithPool(ca.Pool(), func(err error) error {
		var verr *tls.CertificateVerificationError
		if !errors.As(err, &verr) {
			return err // a connection problem is not a CA change
		}
		if _, unknown := errors.AsType[x509.UnknownAuthorityError](verr.Err); !unknown {
			// Go checks the name and validity before it builds a chain, so a name or validity
			// error says nothing about who signed the certificate. Only a chain that does lead
			// to the pinned CA is a plain name or validity problem; any other is a CA change.
			if !nameOrValidityError(verr.Err) || chainTrusted(verr.UnverifiedCertificates, ca.Pool()) {
				return err
			}
		}
		kind, fp, _ := presentedTop(verr.UnverifiedCertificates)
		return &PinnedCAChangedError{Pinned: ca.Fingerprint, Presented: fp, Kind: kind, Err: err}
	})
}

// nameOrValidityError reports whether err is the kind Go raises before it looks at the chain:
// a certificate for other names, or one outside its validity (or otherwise unusable).
func nameOrValidityError(err error) bool {
	var hostErr x509.HostnameError
	var invalid x509.CertificateInvalidError
	return errors.As(err, &hostErr) || errors.As(err, &invalid)
}

// chainTrusted reports whether the presented certificates lead to roots (nil: the system
// pool), ignoring the host name and the clock. It exists because a name or validity error
// carries a certificate of any origin: nothing read from it (its names, a URL to use) may
// reach the user as advice unless the chain verifies. The clock is set inside the chain's
// validity window so an expired but genuine certificate is not mistaken for a foreign one.
func chainTrusted(certs []*x509.Certificate, roots *x509.CertPool) bool {
	if len(certs) == 0 {
		return false
	}
	inter := x509.NewCertPool()
	at := certs[0].NotBefore
	for _, c := range certs[1:] {
		inter.AddCert(c)
		if c.NotBefore.After(at) {
			at = c.NotBefore
		}
	}
	_, err := certs[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   at,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err == nil
}

// untrustedNameError is a name or validity failure whose presented chain does not lead to
// the roots the client trusts. DescribeTransportError reports it as an untrusted CA and
// never repeats the certificate's names as advice.
type untrustedNameError struct {
	Err   error
	Chain []*x509.Certificate
}

func (e *untrustedNameError) Error() string { return e.Err.Error() }
func (e *untrustedNameError) Unwrap() error { return e.Err }

// systemRootsNameError is a wrong-name failure whose chain does verify against the system
// roots. That only proves some public CA certified those names: anyone can get such a
// certificate for a domain they own, so (unlike a pin or an explicit CA file, which only the
// server's administrator issues from) it is no ground for a "use <certificate name>" URL.
type systemRootsNameError struct {
	Err error
}

func (e *systemRootsNameError) Error() string { return e.Err.Error() }
func (e *systemRootsNameError) Unwrap() error { return e.Err }

// chainTrustedFunc is chainTrusted; tests replace it because the system roots cannot be given
// a test CA on every platform.
var chainTrustedFunc = chainTrusted

// wrapUntrustedName marks a name or validity failure whose chain does not lead to roots, and
// (roots nil, the system pool) a wrong-name failure whose chain does, which carries no URL advice.
func wrapUntrustedName(roots *x509.CertPool) func(error) error {
	return func(err error) error {
		var verr *tls.CertificateVerificationError
		if !errors.As(err, &verr) || !nameOrValidityError(verr.Err) {
			return err
		}
		if !chainTrustedFunc(verr.UnverifiedCertificates, roots) {
			return &untrustedNameError{Err: err, Chain: verr.UnverifiedCertificates}
		}
		if _, isName := errors.AsType[x509.HostnameError](verr.Err); isName && roots == nil {
			return &systemRootsNameError{Err: err}
		}
		return err
	}
}

// LoadPinnedCA reads a pin file and checks it still holds exactly the CA with fingerprint.
func LoadPinnedCA(caFile, fingerprint string) (*PinnedCA, error) {
	want, err := ParseCAFingerprint(fingerprint)
	if err != nil {
		return nil, fmt.Errorf("the stored CA pin %q is not a fingerprint (%w). Next step: log in again with `keyorix login --ca-fingerprint <fingerprint>`", cliout.SanitizeForTerminal(fingerprint), err)
	}
	certs, err := loadCACerts(caFile)
	if err != nil {
		return nil, err
	}
	if len(certs) != 1 || sha256.Sum256(certs[0].Raw) != want {
		return nil, fmt.Errorf("the pinned CA file %s no longer holds the CA pinned at login (%s): it was changed on disk. "+
			"Next step: log in again with `keyorix login --ca-fingerprint <fingerprint>` using the fingerprint from the server's administrator",
			caFile, formatSum(want))
	}
	return &PinnedCA{
		Cert:        certs[0],
		Fingerprint: formatSum(want),
		PEM:         pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certs[0].Raw}),
	}, nil
}

// untrustedMessage is the refusal for a chain this machine does not trust and no pin
// covers. It shows the fingerprint it saw only so the operator can compare it; it never
// offers to trust it (ADR-126 decision 3).
func untrustedMessage(where, reason string, chain []*x509.Certificate) string {
	kind, fp, _ := presentedTop(chain)
	switch kind {
	case PresentedRootCA:
		return fmt.Sprintf("cannot trust the TLS certificate of %s: its CA is not trusted on this machine (%s). "+
			"The server presented a CA with fingerprint %s; it is shown only so you can compare it, and nothing was trusted or sent. "+
			"Next step: get the CA fingerprint from the server's administrator (the server prints it when it creates its CA) and run "+
			"`keyorix login --ca-fingerprint <fingerprint>`, or point the CLI at the CA file your organisation gives you with "+
			"--ca-file <ca.pem> (or `keyorix config set ca_file <ca.pem>`).", where, reason, fp)
	case PresentedSelfSignedCert:
		return fmt.Sprintf("cannot trust the TLS certificate of %s: it is a self-signed certificate that this machine does not trust (%s). "+
			"Its fingerprint is %s; it is shown only so you can compare it, and nothing was trusted or sent. "+
			"Next step: get the server's certificate file from its administrator and point the CLI at it with --ca-file <server.crt> "+
			"(or `keyorix config set ca_file <server.crt>`).", where, reason, fp)
	case PresentedNoRoot:
		return fmt.Sprintf("cannot trust the TLS certificate of %s: its CA is not trusted on this machine (%s), and the server did not "+
			"send its root CA (the top certificate it sent has fingerprint %s). Nothing was trusted or sent. "+
			"Next step: point the CLI at the root CA file your organisation gives you with --ca-file <ca.pem> "+
			"(or `keyorix config set ca_file <ca.pem>`).", where, reason, fp)
	}
	return fmt.Sprintf("cannot trust the TLS certificate of %s (%s). Nothing was trusted or sent. "+
		"Next step: run `keyorix login --ca-fingerprint <fingerprint>` with the CA fingerprint from the server's administrator, "+
		"or point the CLI at a CA file with --ca-file <ca.pem> (or `keyorix config set ca_file <ca.pem>`).", where, reason)
}

// wrongNameMessage says which names a certificate is for and which one was used, and
// suggests the request URL with the certificate's first name (ADR-126 2.11).
func wrongNameMessage(where, rawURL string, hostErr x509.HostnameError) string {
	use := "use a server URL with one of the certificate's names"
	if names := certNames(hostErr.Certificate); len(names) > 0 {
		if u, err := url.Parse(rawURL); err == nil && u.Host != "" {
			host := names[0]
			if p := u.Port(); p != "" {
				host = net.JoinHostPort(host, p)
			} else if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
			use = fmt.Sprintf("use %s://%s", u.Scheme, host)
		}
	}
	return fmt.Sprintf("cannot trust the TLS certificate of %s: %s. Nothing was sent. "+
		"Next step: %s, or ask the server's administrator to add %s "+
		"to the server's certificate names (server.certificates.names).", where, describeHostname(hostErr), use, cliout.SanitizeForTerminal(hostErr.Host))
}

// systemRootsWrongNameMessage is the wrong-name refusal when trust is the system roots: it
// repeats none of the certificate's names and offers no URL to switch to.
func systemRootsWrongNameMessage(where string, hostErr x509.HostnameError) string {
	return fmt.Sprintf("cannot trust the TLS certificate of %s: it is not for the host you connected to (%s). Nothing was sent. "+
		"Next step: ask the server's administrator for the correct server URL and to check the server's certificate names "+
		"(server.certificates.names). Do not switch to a URL only because a certificate names it.",
		where, cliout.SanitizeForTerminal(hostErr.Host))
}

func describeHostname(hostErr x509.HostnameError) string {
	names := certNames(hostErr.Certificate)
	if len(names) == 0 {
		return fmt.Sprintf("the certificate names no host (no subject alternative names); you connected to %s", cliout.SanitizeForTerminal(hostErr.Host))
	}
	return fmt.Sprintf("the certificate is for %s; you connected to %s", strings.Join(names, ", "), cliout.SanitizeForTerminal(hostErr.Host))
}

// certNames lists a certificate's DNS and IP names, sanitised for the terminal.
func certNames(c *x509.Certificate) []string {
	if c == nil {
		return nil
	}
	names := make([]string, 0, len(c.DNSNames)+len(c.IPAddresses))
	for _, n := range c.DNSNames {
		names = append(names, cliout.SanitizeForTerminal(n))
	}
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	return names
}

// describeVerifyFailure is one clause for a handshake that did not verify.
func describeVerifyFailure(err error, host string) string {
	if hostErr, ok := errors.AsType[x509.HostnameError](err); ok {
		return describeHostname(hostErr)
	}
	if verr, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return cliout.SanitizeForTerminal(verr.Err.Error())
	}
	return fmt.Sprintf("could not complete the handshake with %s: %s", host, cliout.SanitizeForTerminal(err.Error()))
}
