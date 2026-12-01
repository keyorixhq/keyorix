package localca

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/clockcheck"
)

// maxChainLen bounds the presented chain (leaf, issuer, root, one spare).
const maxChainLen = 4

// Clock returns the current time. It is injected so every rule that depends on
// "now" is tested with fixed instants.
type Clock func() time.Time

// VerifyOptions configures VerifyLeaf and VerifyIssuer.
type VerifyOptions struct {
	// Names are the configured server names (loopback is added automatically,
	// as in the templates). The leaf must carry exactly these SANs.
	Names []string
	// Now is the clock; nil means time.Now.
	Now Clock
	// BuildDate is the binary's build date (internal/version.BuildDate), the
	// floor of the plausible-clock rule; "" falls back to clockcheck.MinPlausible.
	BuildDate string
}

func (o VerifyOptions) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// Fingerprint is the SHA-256 of a DER certificate in the form the banner and
// `--ca-fingerprint` use: "SHA256:" and colon-separated upper-case hex.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return "SHA256:" + strings.Join(parts, ":")
}

// checkClock applies the plausible-clock rule of ADR-126 2.14: a private-ca
// certificate is never judged, minted or accepted on a clock earlier than the
// build. The caller decides what to do with the error (private-ca refuses).
func (o VerifyOptions) checkClock() (time.Time, error) {
	now := o.now()
	if ok, floor := clockcheck.Plausible(now, o.BuildDate); !ok {
		return now, newError(ProblemClockImplausible, nil, nil, "%s", clockcheck.ImplausibleMessage(now, floor))
	}
	return now, nil
}

func parseDER(what string, der []byte) (*x509.Certificate, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, newError(ProblemMalformedCert, err, nil, "the %s cannot be read as a certificate", what)
	}
	return c, nil
}

// VerifyLeaf checks a presented chain (leaf first, then the issuer; the root
// may follow and is ignored: the only trust anchor is rootDER) against
// ADR-126 2.3. In order:
//
//  1. the name list is valid (ParseNames errors pass through);
//  2. the clock is plausible (ProblemClockImplausible) and the leaf is inside
//     its validity window on that clock (ProblemNotYetValid, ProblemExpired);
//  3. the leaf chains to rootDER through the presented issuer, with serverAuth,
//     by crypto/x509 itself (ProblemNotChained, ProblemExpired for an expired
//     CA, ProblemIssuerInvalid, ProblemWrongKeyUsage, ProblemNameOutsideCA);
//  4. every SAN of the leaf lies inside the name constraints of every CA above
//     it, and the leaf has no SAN of a type those constraints cannot express
//     (ProblemNameOutsideCA);
//  5. the SANs are exactly the configured names plus loopback: a missing name is
//     ProblemNameNotCovered, an extra one ProblemNameNotConfigured.
//
// Steps 3 and 4 are independent implementations of the same rule; a leaf must
// pass both, so neither can quietly make the other's gap acceptable.
func VerifyLeaf(chainDER [][]byte, rootDER []byte, o VerifyOptions) error {
	names, err := ParseNames(o.Names)
	if err != nil {
		return err
	}
	now, err := o.checkClock()
	if err != nil {
		return err
	}
	if len(chainDER) == 0 || len(chainDER) > maxChainLen {
		return newError(ProblemMalformedCert, nil, nil,
			"the server presented %d certificates; expected the leaf and its issuer (at most %d)", len(chainDER), maxChainLen)
	}
	leaf, err := parseDER("server certificate", chainDER[0])
	if err != nil {
		return err
	}
	inter := x509.NewCertPool()
	for i, der := range chainDER[1:] {
		c, err := parseDER(fmt.Sprintf("certificate %d of the chain", i+2), der)
		if err != nil {
			return err
		}
		inter.AddCert(c)
	}
	root, err := parseDER("root certificate", rootDER)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)

	if msg := clockcheck.CertWindowIssue(leaf, now, 0); msg != "" {
		p := ProblemExpired
		if now.Before(leaf.NotBefore) {
			p = ProblemNotYetValid
		}
		return newError(p, nil, nil, "%s", msg)
	}
	if leaf.IsCA {
		return newError(ProblemWrongKeyUsage, nil, nil, "the server certificate is marked as a certificate authority; a server certificate must not be")
	}

	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSName:       names.All()[0],
	})
	if err != nil {
		return mapX509Error(err)
	}
	if err := checkSANsInsideConstraints(leaf, chains[0][1:]); err != nil {
		return err
	}
	return checkExactSANs(leaf, names)
}

// mapX509Error turns a crypto/x509 verification error into a Problem.
func mapX509Error(err error) error {
	var unknown x509.UnknownAuthorityError
	var inv x509.CertificateInvalidError
	switch {
	case errors.As(err, &unknown):
		return newError(ProblemNotChained, err, nil, "the server certificate does not chain to this private CA's root through its issuer")
	case errors.As(err, &inv):
		who := "a certificate in the chain"
		if inv.Cert != nil {
			who = fmt.Sprintf("the certificate %q", inv.Cert.Subject.CommonName)
		}
		switch inv.Reason {
		case x509.Expired:
			return newError(ProblemExpired, err, nil, "%s is expired or not yet valid on this clock", who)
		case x509.CANotAuthorizedForThisName, x509.UnconstrainedName, x509.NameConstraintsWithoutSANs:
			return newError(ProblemNameOutsideCA, err, nil, "%s names a host the CA's name constraints do not permit", who)
		case x509.IncompatibleUsage:
			return newError(ProblemWrongKeyUsage, err, nil, "%s is not allowed to be used for a TLS server", who)
		case x509.NotAuthorizedToSign, x509.TooManyIntermediates, x509.TooManyConstraints:
			return newError(ProblemIssuerInvalid, err, nil, "%s is not allowed to sign certificates here (the chain is longer than the CA permits)", who)
		}
		return newError(ProblemNotChained, err, nil, "the server certificate chain is not valid: %s", inv.Detail)
	}
	var host x509.HostnameError
	if errors.As(err, &host) {
		return newError(ProblemNameNotCovered, err, []string{host.Host}, "the server certificate does not cover %q", host.Host)
	}
	return newError(ProblemNotChained, err, nil, "the server certificate chain could not be verified")
}

// checkSANsInsideConstraints applies the permitted subtrees of every CA in cas
// to the SANs of leaf. It is deliberately stricter than RFC 5280 in one way: a
// SAN of a type this package never issues (e-mail, URI, other names) is refused,
// since no constraint of ours could ever have permitted it.
func checkSANsInsideConstraints(leaf *x509.Certificate, cas []*x509.Certificate) error {
	if len(leaf.EmailAddresses) > 0 || len(leaf.URIs) > 0 {
		return newError(ProblemNameOutsideCA, nil, nil,
			"the server certificate carries an e-mail or URI name; this CA only issues DNS and IP names")
	}
	for _, ca := range cas {
		if len(ca.PermittedDNSDomains) == 0 && len(ca.PermittedIPRanges) == 0 {
			continue
		}
		for _, d := range leaf.DNSNames {
			if !dnsPermitted(d, ca.PermittedDNSDomains) {
				return newError(ProblemNameOutsideCA, nil, []string{d},
					"the server certificate names %q, which the CA %q is not allowed to issue for", d, ca.Subject.CommonName)
			}
		}
		for _, ip := range leaf.IPAddresses {
			if !ipPermitted(ip, ca.PermittedIPRanges) {
				return newError(ProblemNameOutsideCA, nil, []string{ip.String()},
					"the server certificate names %s, which the CA %q is not allowed to issue for", ip, ca.Subject.CommonName)
			}
		}
	}
	return nil
}

// dnsPermitted: a name is inside a dNSName constraint when it equals it or is a
// subdomain of it (RFC 5280 4.2.1.10). An empty list permits nothing here: every
// CA this package makes lists at least localhost.
func dnsPermitted(name string, permitted []string) bool {
	name = strings.ToLower(name)
	for _, p := range permitted {
		p = strings.ToLower(p)
		if p != "" && (name == p || strings.HasSuffix(name, "."+strings.TrimPrefix(p, "."))) {
			return true
		}
	}
	return false
}

func ipPermitted(ip net.IP, permitted []*net.IPNet) bool {
	for _, r := range permitted {
		if r.Contains(ip) {
			return true
		}
	}
	return false
}

// checkExactSANs requires SANs = configured names + loopback, no more and no
// fewer: the constraint is a ceiling, the SAN list stays exact (ADR-126 2.3).
func checkExactSANs(leaf *x509.Certificate, n Names) error {
	wantDNS, wantIPs := n.withLoopback()
	var missing, extra []string
	for _, d := range wantDNS {
		if !contains(lowerAll(leaf.DNSNames), d) {
			missing = append(missing, d)
		}
	}
	for _, d := range leaf.DNSNames {
		if !contains(wantDNS, strings.ToLower(d)) {
			extra = append(extra, d)
		}
	}
	for _, w := range wantIPs {
		if !hasIP(leaf.IPAddresses, w) {
			missing = append(missing, w.String())
		}
	}
	for _, ip := range leaf.IPAddresses {
		if !hasIP(wantIPs, ip) {
			extra = append(extra, ip.String())
		}
	}
	if len(missing) > 0 {
		return newError(ProblemNameNotCovered, nil, missing,
			"the server certificate does not cover %s; clients using those names will get a name error", strings.Join(missing, ", "))
	}
	if len(extra) > 0 {
		return newError(ProblemNameNotConfigured, nil, extra,
			"the server certificate also names %s, which are not in the configured names", strings.Join(extra, ", "))
	}
	return nil
}

func lowerAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToLower(s)
	}
	return out
}

func hasIP(list []net.IP, ip net.IP) bool {
	for _, x := range list {
		if x.Equal(ip) {
			return true
		}
	}
	return false
}

// VerifyIssuer checks the issuer certificate and its root against the shape
// ADR-126 2.3 prescribes, for the configured names:
//
//   - the clock is plausible and both certificates are inside their windows;
//   - the issuer is signed by the root and the root by itself;
//   - the root is a CA with MaxPathLen 1, the issuer a CA with MaxPathLen 0 that
//     is limited to serverAuth;
//   - both carry critical permitted-subtree constraints equal to the configured
//     names plus loopback. A constraint that lacks a configured name is
//     ProblemNameOutsideCA (the names need `admin tls rotate-ca`); one that
//     permits anything more is ProblemIssuerInvalid ("issuer outside its own
//     constraints", the refusal in the ADR's fail-closed table).
func VerifyIssuer(issuerDER, rootDER []byte, o VerifyOptions) error {
	names, err := ParseNames(o.Names)
	if err != nil {
		return err
	}
	now, err := o.checkClock()
	if err != nil {
		return err
	}
	issuer, err := parseDER("issuer certificate", issuerDER)
	if err != nil {
		return err
	}
	root, err := parseDER("root certificate", rootDER)
	if err != nil {
		return err
	}
	for _, c := range []*x509.Certificate{root, issuer} {
		if msg := clockcheck.CertWindowIssue(c, now, 0); msg != "" {
			p := ProblemExpired
			if now.Before(c.NotBefore) {
				p = ProblemNotYetValid
			}
			return newError(p, nil, nil, "the CA certificate %q: %s", c.Subject.CommonName, msg)
		}
	}
	if err := root.CheckSignatureFrom(root); err != nil {
		return newError(ProblemIssuerInvalid, err, nil, "the root certificate is not validly self-signed")
	}
	if err := issuer.CheckSignatureFrom(root); err != nil {
		return newError(ProblemNotChained, err, nil, "the issuer certificate was not signed by this root")
	}
	if issuer.NotAfter.After(root.NotAfter) {
		return newError(ProblemIssuerInvalid, nil, nil, "the issuer certificate outlives its root")
	}
	if !root.IsCA || !root.BasicConstraintsValid || root.MaxPathLen != rootMaxPathLen {
		return newError(ProblemIssuerInvalid, nil, nil, "the root certificate is not a CA with a path length limit of 1")
	}
	if !issuer.IsCA || !issuer.BasicConstraintsValid || issuer.MaxPathLen != 0 || !issuer.MaxPathLenZero {
		return newError(ProblemIssuerInvalid, nil, nil, "the issuer certificate is not a CA with a path length limit of 0, so it could mint further CAs")
	}
	if len(issuer.ExtKeyUsage) != 1 || issuer.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		return newError(ProblemWrongKeyUsage, nil, nil, "the issuer certificate is not limited to TLS server use")
	}
	for _, c := range []*x509.Certificate{root, issuer} {
		if err := checkCAConstraintsEqual(c, names); err != nil {
			return err
		}
	}
	return nil
}

func checkCAConstraintsEqual(ca *x509.Certificate, n Names) error {
	if !ca.PermittedDNSDomainsCritical {
		return newError(ProblemIssuerInvalid, nil, nil, "the name constraints of %q are not marked critical, so some clients would ignore them", ca.Subject.CommonName)
	}
	if len(ca.ExcludedDNSDomains)+len(ca.ExcludedIPRanges)+len(ca.PermittedEmailAddresses)+len(ca.PermittedURIDomains) > 0 {
		return newError(ProblemIssuerInvalid, nil, nil, "%q carries name constraints of a kind this CA never creates", ca.Subject.CommonName)
	}
	wantDNS, wantRanges := n.constraintSets()
	var want, got []string
	want = append(want, wantDNS...)
	for _, r := range wantRanges {
		want = append(want, r.String())
	}
	got = append(got, lowerAll(ca.PermittedDNSDomains)...)
	for _, r := range ca.PermittedIPRanges {
		got = append(got, r.String())
	}
	var missing, extra []string
	for _, w := range want {
		if !contains(got, w) {
			missing = append(missing, w)
		}
	}
	for _, g := range got {
		if !contains(want, g) {
			extra = append(extra, g)
		}
	}
	// A configured name the CA does not permit is reported first: it is what the
	// operator can act on (rotate the CA), and when names were replaced both
	// lists are non-empty.
	if len(missing) > 0 {
		return newError(ProblemNameOutsideCA, nil, missing,
			"%q does not permit %s: a name added after the CA was created needs `admin tls rotate-ca`", ca.Subject.CommonName, strings.Join(missing, ", "))
	}
	if len(extra) > 0 {
		return newError(ProblemIssuerInvalid, nil, extra,
			"%q permits %s beyond the configured names: it is broader than this server's configuration allows", ca.Subject.CommonName, strings.Join(extra, ", "))
	}
	return nil
}
