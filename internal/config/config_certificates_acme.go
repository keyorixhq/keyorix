package config

import (
	"errors"
	"fmt"
	"net/mail"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/keyorixhq/keyorix/internal/localca"
)

// ErrPublicACMEInAirgapBuild refuses source acme with a public ACME directory
// (Let's Encrypt when directory_url is empty) in the air-gapped server profile
// (ADR-126 2.6, ADR-125 design point 7). An internal directory_url (step-ca, an
// enterprise ACME endpoint) is accepted: it is on the same network.
var ErrPublicACMEInAirgapBuild = errors.New("server.certificates.acme.directory_url names a public ACME CA, and the air-gapped server profile never contacts the internet")

// publicACMEDomains are the registrable domains of the public ACME CAs the
// air-gapped build refuses "by URL" (ADR-126 2.6). A directory host equal to
// one of them or under it is public. The list is what can be named, not every
// public CA: a CA missing here is caught only because the air-gapped host has
// no route to it.
var publicACMEDomains = []string{
	"letsencrypt.org", // Let's Encrypt (production and staging)
	"zerossl.com",
	"pki.goog", // Google Trust Services
	"buypass.com",
	"buypass.no",
	"ssl.com",
	"digicert.com",
	"sectigo.com",
}

// IsAirgapProfile reports whether this binary is the air-gapped server profile.
func IsAirgapProfile() bool { return airgapProfile }

// ACMEDirectoryHost returns the host of the ACME directory source acme uses:
// directory_url's, or Let's Encrypt's when it is empty. It names the directory
// in logs and audit records (never the full URL, which may carry a path token).
func (a ACMECertConfig) ACMEDirectoryHost() string {
	if a.DirectoryURL == "" {
		return "acme-v02.api.letsencrypt.org"
	}
	u, err := url.Parse(a.DirectoryURL)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}

// validateACMEDirectoryForProfile returns ErrPublicACMEInAirgapBuild (wrapped,
// with the fix) when airgap is true and the directory is public. A parameter,
// like validateAutoCertForProfile's, so the default build's tests exercise
// the air-gapped decision too.
func validateACMEDirectoryForProfile(a ACMECertConfig, airgap bool) error {
	if !airgap {
		return nil
	}
	host := a.ACMEDirectoryHost()
	public := slices.ContainsFunc(publicACMEDomains, func(d string) bool {
		return host == d || strings.HasSuffix(host, "."+d)
	})
	if !public {
		return nil
	}
	what := "is empty, which means Let's Encrypt"
	if a.DirectoryURL != "" {
		what = "names the public ACME CA at " + host
	}
	return fmt.Errorf("%w: server.certificates.acme.directory_url %s. Set it to the directory of your internal ACME CA (for example step-ca: https://ca.internal/acme/acme/directory), or use source private-ca or byo, or the full server build if this host can reach the internet",
		ErrPublicACMEInAirgapBuild, what)
}

// validateACMENames: an ACME certificate can hold only DNS names the CA can
// validate, and autocert answers only names with a dot in them. An IP
// address, localhost or a single-label name in names would be a name clients
// type and the certificate never covers, so it is refused at start rather than
// found as a name error by the first client.
func validateACMENames(names localca.Names) error {
	for _, n := range names.All() {
		_, ipErr := netip.ParseAddr(n)
		if ipErr == nil || n == "localhost" || !strings.Contains(n, ".") {
			return fmt.Errorf("server.certificates.names: %q cannot be in an ACME certificate (an ACME CA issues only for DNS names with a domain it can validate): remove it, or use source private-ca for machine-local and IP names", n)
		}
	}
	return nil
}

// validateACMEEmail: the account contact is one plain address; autocert adds
// the mailto: scheme itself.
func validateACMEEmail(p, email string) error {
	if email == "" {
		return nil
	}
	a, err := mail.ParseAddress(email)
	if err != nil || a.Address != email || a.Name != "" || strings.Contains(email, ":") {
		return fmt.Errorf("%s.email must be one plain e-mail address, such as ops@example.com (no name, no mailto:, no list)", p)
	}
	return nil
}

// validateACMEListeners: with source acme the HTTPS listener serves the ACME
// certificate and answers the TLS-ALPN-01 challenge, so it must be on with TLS;
// an enabled gRPC listener serves the same certificate (one identity, ADR-126
// 2.6), so it needs TLS too. The legacy auto_cert is replaced by the source,
// and a legacy tls.domains entry outside names is a domain the source would
// never obtain (ADR-126 2.14: "domain not in names").
func validateACMEListeners(c *Config, names localca.Names) error {
	h := c.Server.HTTP
	if !h.Enabled {
		return errors.New("server.certificates.source is acme but server.http.enabled is false: the HTTPS listener serves the ACME certificate and answers the CA's challenge; enable it")
	}
	if !h.TLS.Enabled {
		return errors.New("server.certificates.source is acme but server.http.tls.enabled is false: set it to true so the listener serves the ACME certificate")
	}
	if h.TLS.AutoCert {
		return errors.New("server.certificates.source is acme but server.http.tls.auto_cert is on: source acme replaces auto_cert; remove auto_cert (and tls.domains) and list the domains in server.certificates.names")
	}
	for _, d := range h.TLS.Domains {
		canon := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if !slices.Contains(names.All(), canon) {
			return fmt.Errorf("server.http.tls.domains lists %q, which is not in server.certificates.names: with source acme the certificate is obtained only for the names; add it to server.certificates.names or remove it from tls.domains", d)
		}
	}
	if g := c.Server.GRPC; g.Enabled && !g.TLS.Enabled {
		return errors.New("server.certificates.source is acme but server.grpc.tls.enabled is false: the gRPC listener serves the same ACME certificate; set it to true, or disable the gRPC listener")
	}
	return nil
}

// CheckACMEChoice judges the names and the acme block `admin init` is about
// to write with the rules Validate applies at start (everything but the
// listeners, which init writes itself), so init never writes an acme config
// the server would refuse. airgap is the build's profile (IsAirgapProfile),
// a parameter so init's tests can stand in for the air-gapped build.
func CheckACMEChoice(rawNames []string, a ACMECertConfig, airgap bool) error {
	const p = "server.certificates.acme"
	names, err := parseCertNames(rawNames, CertSourceACME)
	if err != nil {
		return err
	}
	if err := validateACME(p, a, names); err != nil {
		return err
	}
	if err := validateACMENames(names); err != nil {
		return err
	}
	if err := validateACMEEmail(p, a.Email); err != nil {
		return err
	}
	return validateACMEDirectoryForProfile(a, airgap)
}
