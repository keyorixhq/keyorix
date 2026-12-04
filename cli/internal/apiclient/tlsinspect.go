package apiclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"time"

	"github.com/keyorixhq/keyorix/cli/internal/cliout"
)

// ErrNotHTTPS is returned by InspectTLS for a server URL that does not use TLS.
var ErrNotHTTPS = errors.New("server URL is not https")

// CertInfo is the part of an X.509 certificate `keyorix doctor` shows.
type CertInfo struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	DNSNames  []string  `json:"dns_names,omitempty"`
	IPs       []string  `json:"ip_addresses,omitempty"`
	IsCA      bool      `json:"is_ca"`
}

// TLSReport is what a TLS handshake with the server showed.
type TLSReport struct {
	Host string `json:"host"`
	// TrustSource names the roots the chain was checked against: "system roots" or the
	// --ca-file path.
	TrustSource string `json:"trust_source"`
	// Verified is true when the chain verifies against TrustSource for Host.
	Verified bool `json:"verified"`
	// VerifyError is why it did not (empty when Verified).
	VerifyError string `json:"verify_error,omitempty"`
	// TLSVersion is the negotiated protocol version, when the handshake completed.
	TLSVersion string `json:"tls_version,omitempty"`
	// KeyExchange is the key-exchange group the handshake negotiated (for example
	// "X25519MLKEM768"), when the handshake completed and used an ECDHE group.
	KeyExchange string `json:"key_exchange,omitempty"`
	// PostQuantumKeyExchange is true when KeyExchange is a hybrid with an ML-KEM
	// component. It says nothing about the certificate chain, which is classical.
	PostQuantumKeyExchange bool `json:"post_quantum_key_exchange,omitempty"`
	// Chain is the server's chain, leaf first. After a verification failure it is the
	// unverified chain the server presented, when the error carries it.
	Chain []CertInfo `json:"chain,omitempty"`
	// UnknownAuthority is true when verification failed because the chain does not lead to
	// a trusted CA (as opposed to a name, validity or usage problem).
	UnknownAuthority bool `json:"unknown_authority,omitempty"`
	// PresentedCAFingerprint is the SHA-256 fingerprint (FormatCAFingerprint form) of the top
	// of the chain: the root of the verified chain, or the top certificate the server
	// presented when verification failed. A diagnostic to compare, never a trust decision.
	PresentedCAFingerprint string `json:"presented_ca_fingerprint,omitempty"`
	// PresentedCAKind says what that top certificate is (root CA, self-signed certificate,
	// or a chain without its root).
	PresentedCAKind PresentedCAKind `json:"presented_ca_kind,omitempty"`
	// NameMismatch, when the certificate is not for Host, says which names it is for.
	NameMismatch string `json:"name_mismatch,omitempty"`
	// NameFromSystemRoots is true when NameMismatch comes from a chain that verifies against the
	// system roots (no CA file or pin). Any domain owner can hold such a certificate, so its
	// names are not repeated and no URL is suggested from it.
	NameFromSystemRoots bool `json:"name_from_system_roots,omitempty"`
}

// InspectTLS performs a TLS handshake with the server named by serverURL and reports
// what it found. It sends no HTTP request and never skips verification: a certificate
// that does not verify is reported through TLSReport.Verified/VerifyError (with the
// chain taken from the verification error), not trusted. caFile, when non-empty,
// replaces the system roots exactly as it does for API calls. The returned error is
// for problems that are not certificate verdicts (not https, cannot connect).
func InspectTLS(ctx context.Context, serverURL, caFile string) (TLSReport, error) {
	u, err := url.Parse(serverURL)
	if err != nil || u.Host == "" {
		return TLSReport{}, fmt.Errorf("invalid server URL %q", serverURL)
	}
	if u.Scheme != "https" {
		return TLSReport{}, ErrNotHTTPS
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	rep := TLSReport{Host: net.JoinHostPort(host, port), TrustSource: "system roots"}

	cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	var roots *x509.CertPool // nil: the system roots
	if caFile != "" {
		pool, err := LoadCAPool(caFile)
		if err != nil {
			return rep, fmt.Errorf("CA file %s: %w", caFile, err)
		}
		roots = pool
		cfg.RootCAs = pool
		rep.TrustSource = caFile
	}

	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: cfg}
	conn, err := d.DialContext(dialCtx, "tcp", rep.Host)
	if err == nil {
		defer func() { _ = conn.Close() }()
		st := conn.(*tls.Conn).ConnectionState()
		rep.Verified = true
		rep.TLSVersion = tls.VersionName(st.Version)
		rep.KeyExchange, rep.PostQuantumKeyExchange = keyExchangeName(st.CurveID)
		top := st.PeerCertificates
		if len(st.VerifiedChains) > 0 {
			top = st.VerifiedChains[0]
		}
		rep.Chain = certInfos(top)
		rep.PresentedCAKind, rep.PresentedCAFingerprint, _ = presentedTop(top)
		return rep, nil
	}

	if err := rep.applyVerifyError(err, roots); err != nil {
		return rep, err
	}
	return rep, nil
}

// applyVerifyError records a certificate verdict from a failed handshake in rep, with whatever
// chain the error carries. It returns err unchanged when it is not a certificate verdict.
// roots is what the handshake trusted (nil: the system roots).
func (rep *TLSReport) applyVerifyError(err error, roots *x509.CertPool) error {
	var presented []*x509.Certificate
	var (
		verifyErr   *tls.CertificateVerificationError
		unknownAuth x509.UnknownAuthorityError
		hostErr     x509.HostnameError
		invalid     x509.CertificateInvalidError
	)
	switch {
	case errors.As(err, &verifyErr):
		rep.VerifyError = verifyErr.Err.Error()
		presented = verifyErr.UnverifiedCertificates
	case errors.As(err, &unknownAuth):
		rep.VerifyError = unknownAuth.Error()
		presented = []*x509.Certificate{unknownAuth.Cert}
	case errors.As(err, &hostErr):
		rep.VerifyError = hostErr.Error()
		presented = []*x509.Certificate{hostErr.Certificate}
	case errors.As(err, &invalid):
		rep.VerifyError = invalid.Error()
		presented = []*x509.Certificate{invalid.Cert}
	default:
		return err
	}
	rep.Chain = certInfos(presented)
	rep.PresentedCAKind, rep.PresentedCAFingerprint, _ = presentedTop(presented)
	rep.UnknownAuthority = errors.As(err, &unknownAuth)
	if !rep.UnknownAuthority && (errors.As(err, &hostErr) || errors.As(err, &invalid)) && !chainTrustedFunc(presented, roots) {
		// Go checks the name and validity before the chain, so this verdict does not say the
		// CA is trusted: it is an untrusted CA, and the names it carries are not reported.
		rep.UnknownAuthority = true
	}
	if !rep.UnknownAuthority && errors.As(err, &hostErr) {
		if roots == nil {
			// The chain verifies against the system roots, which any domain owner can use: say the
			// name is wrong, repeat none of the certificate's names, and let doctor offer no URL.
			rep.NameFromSystemRoots = true
			rep.NameMismatch = fmt.Sprintf("the certificate is not for the host you connected to (%s)", cliout.SanitizeForTerminal(hostErr.Host))
		} else {
			rep.NameMismatch = describeHostname(hostErr)
		}
	}
	return nil
}

// keyExchangeName names a negotiated group and says whether it is an ML-KEM hybrid. An
// unknown group is named by its code point; a zero id (no ECDHE group) is "".
func keyExchangeName(id tls.CurveID) (name string, postQuantum bool) {
	switch id {
	case 0:
		return "", false
	case tls.X25519MLKEM768:
		return "X25519MLKEM768", true
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768", true
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024", true
	case tls.X25519:
		return "X25519", false
	case tls.CurveP256:
		return "P-256", false
	case tls.CurveP384:
		return "P-384", false
	case tls.CurveP521:
		return "P-521", false
	default:
		return fmt.Sprintf("group-0x%04x", uint16(id)), false
	}
}

func certInfos(certs []*x509.Certificate) []CertInfo {
	out := make([]CertInfo, 0, len(certs))
	for _, c := range certs {
		if c == nil {
			continue
		}
		out = append(out, CertInfo{
			Subject:   c.Subject.String(),
			Issuer:    c.Issuer.String(),
			NotBefore: c.NotBefore,
			NotAfter:  c.NotAfter,
			DNSNames:  c.DNSNames,
			IPs:       ipStrings(c.IPAddresses),
			IsCA:      c.IsCA,
		})
	}
	return out
}

func ipStrings(ips []net.IP) []string {
	if len(ips) == 0 {
		return nil
	}
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip.String()
	}
	return out
}
