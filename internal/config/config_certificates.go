package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/localca"
)

// Values of server.certificates.source (ADR-126 section 2.1). An absent block is
// the legacy behaviour (http.tls / grpc.tls files, or auto_cert) and is not a value.
const (
	CertSourcePrivateCA = "private-ca"
	CertSourceBYO       = "byo"
	CertSourceACME      = "acme"
	CertSourceProxy     = "proxy"
)

// Values of server.certificates.private_ca.root_key (ADR-126 section 2.3,
// decision "root-key-mode c"): an empty value means export, never discard.
const (
	CertRootKeyExport  = "export"
	CertRootKeyDiscard = "discard"
)

// Bounds for the day/year duration forms, so a typo such as "9000000y" is a
// config error rather than an overflowed time.Duration.
const (
	maxCertLifetimeDays  = 36500 // 100 years
	maxCertLifetimeYears = 100
)

// CertificatesConfig is the server.certificates block: one TLS identity per
// server, chosen once, applied to both listeners (ADR-126 section 2.1). It is
// separate from the per-listener tls_mode (the TLS version policy), whose name it
// must not reuse. In this PR the block is only parsed and validated: nothing
// reads the files it names and no listener behaves differently. The wiring is
// PR-4 (private-ca), PR-5 (byo), PR-6 (proxy) and PR-11 (acme).
//
// Source empty and every other field empty is the legacy configuration.
type CertificatesConfig struct {
	// Source is "private-ca", "byo", "acme" or "proxy". Empty = the block is absent
	// (legacy behaviour); any other field set while Source is empty is refused.
	Source string `yaml:"source,omitempty"`
	// Names are the names clients type: DNS names and IP literals, exact only.
	// It is the single source of truth for the server's names.
	Names     []string        `yaml:"names,omitempty"`
	PrivateCA PrivateCAConfig `yaml:"private_ca,omitempty"`
	ACME      ACMECertConfig  `yaml:"acme,omitempty"`
	BYO       BYOCertConfig   `yaml:"byo,omitempty"`
}

// PrivateCAConfig configures source: private-ca. Durations accept Go syntax
// ("720h", "2m") and the day and year forms "90d" and "5y" (a year is 365 days).
type PrivateCAConfig struct {
	// LeafLifetime is the server certificate's lifetime. Empty = 90d.
	LeafLifetime string `yaml:"leaf_lifetime,omitempty"`
	// RenewBefore is how long before expiry the leaf is renewed. Empty = 30d.
	RenewBefore string `yaml:"renew_before,omitempty"`
	// CALifetime is the root's and issuer's lifetime. Empty = 5y.
	CALifetime string `yaml:"ca_lifetime,omitempty"`
	// RootKey is "export" (the default when empty) or "discard" (explicit opt-in).
	// Export writes the root key only as a passphrase-encrypted file to
	// RootKeyExportPath; discard destroys it after the issuer is signed.
	RootKey string `yaml:"root_key,omitempty"`
	// RootKeyExportPath is where the encrypted root key is written (removable media).
	RootKeyExportPath string `yaml:"root_key_export_path,omitempty"`
	// RootKeyPassphraseFile names a 0600 file holding the export passphrase when
	// there is no TTY. The KEYORIX_CA_ROOT_KEY_PASSPHRASE variable is the other
	// source; a passphrase is never a command-line argument or a config value.
	RootKeyPassphraseFile string `yaml:"root_key_passphrase_file,omitempty"`
	// ExportCAFile is an optional path for a public copy of the root (0644).
	ExportCAFile string `yaml:"export_ca_file,omitempty"`
}

// ACMECertConfig configures source: acme. The names come from
// server.certificates.names.
type ACMECertConfig struct {
	// DirectoryURL is the ACME directory. Empty = Let's Encrypt; set it for an
	// internal ACME CA (step-ca, an enterprise endpoint). https only.
	DirectoryURL string `yaml:"directory_url,omitempty"`
	// Email is the account contact.
	Email string `yaml:"email,omitempty"`
	// EABKeyIDFile and EABHMACKeyFile name files holding the external account
	// binding key id and HMAC key, for a CA that requires binding. Both or neither.
	EABKeyIDFile   string `yaml:"eab_key_id_file,omitempty"`
	EABHMACKeyFile string `yaml:"eab_hmac_key_file,omitempty"`
}

// BYOCertConfig configures source: byo, a certificate pair from the
// organisation's own PKI.
type BYOCertConfig struct {
	CertFile string `yaml:"cert_file,omitempty"`
	KeyFile  string `yaml:"key_file,omitempty"`
	// CABundleFile is the chain to validate against; empty = the system roots.
	CABundleFile string `yaml:"ca_bundle_file,omitempty"`
}

// Declared reports whether the block is present at all (any field set).
func (c CertificatesConfig) Declared() bool {
	return c.Source != "" || len(c.Names) > 0 ||
		c.PrivateCA != (PrivateCAConfig{}) || c.ACME != (ACMECertConfig{}) || c.BYO != (BYOCertConfig{})
}

// EffectiveRootKey returns RootKey with the default applied: export.
func (p PrivateCAConfig) EffectiveRootKey() string {
	if p.RootKey == "" {
		return CertRootKeyExport
	}
	return p.RootKey
}

// Lifetimes returns the leaf lifetime, the renewal margin and the CA lifetime
// with the ADR-126 defaults (90d, 30d, 5y) applied to empty values. It does not
// check the relations between them; validateCertificatesSection does.
func (p PrivateCAConfig) Lifetimes() (leaf, renewBefore, ca time.Duration, err error) {
	if leaf, err = certDuration("server.certificates.private_ca.leaf_lifetime", p.LeafLifetime, localca.DefaultLeafLifetime); err != nil {
		return 0, 0, 0, err
	}
	if renewBefore, err = certDuration("server.certificates.private_ca.renew_before", p.RenewBefore, localca.DefaultRenewBefore); err != nil {
		return 0, 0, 0, err
	}
	if ca, err = certDuration("server.certificates.private_ca.ca_lifetime", p.CALifetime, localca.DefaultCALifetime); err != nil {
		return 0, 0, 0, err
	}
	return leaf, renewBefore, ca, nil
}

func certDuration(key, raw string, def time.Duration) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def, nil
	}
	d, err := parseCertDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%s is not a valid duration (%w): write it like 90d, 5y, 720h or 2m", key, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s must be longer than zero", key)
	}
	return d, nil
}

// parseCertDuration accepts a Go duration, or an integer followed by "d" (days)
// or "y" (365-day years).
func parseCertDuration(s string) (time.Duration, error) {
	var unit time.Duration
	var limit int
	var word string
	switch {
	case strings.HasSuffix(s, "d"):
		unit, limit, word = 24*time.Hour, maxCertLifetimeDays, "days"
	case strings.HasSuffix(s, "y"):
		unit, limit, word = 365*24*time.Hour, maxCertLifetimeYears, "years"
	default:
		return time.ParseDuration(s)
	}
	n, err := strconv.Atoi(s[:len(s)-1])
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%q is not a whole number of %s", s, word)
	}
	if n > limit {
		return 0, fmt.Errorf("%q is more than the maximum of %d %s", s, limit, word)
	}
	return time.Duration(n) * unit, nil
}

// validateCertificatesSection checks server.certificates (Validate step). An
// absent block is valid and untouched: that is the legacy configuration. It reads
// nothing from disk: paths are checked for presence, not existence; reading them
// is the wiring PRs' job.
func validateCertificatesSection(c *Config) error {
	cert := c.Server.Certificates
	if !cert.Declared() {
		return nil
	}
	const p = "server.certificates"
	modes := []string{CertSourcePrivateCA, CertSourceBYO, CertSourceACME, CertSourceProxy}
	switch cert.Source {
	case "":
		return fmt.Errorf("%s is set but %s.source is empty: choose one of %s, or remove the block to keep the legacy http.tls / grpc.tls certificate settings",
			p, p, strings.Join(modes, ", "))
	case CertSourcePrivateCA, CertSourceBYO, CertSourceACME, CertSourceProxy:
	default:
		return fmt.Errorf("%s.source is not a known mode: use one of %s", p, strings.Join(modes, ", "))
	}

	// A sub-block for another mode is a setting that would silently do nothing.
	for _, sb := range []struct {
		mode, key string
		set       bool
	}{
		{CertSourcePrivateCA, "private_ca", cert.PrivateCA != PrivateCAConfig{}},
		{CertSourceACME, "acme", cert.ACME != ACMECertConfig{}},
		{CertSourceBYO, "byo", cert.BYO != BYOCertConfig{}},
	} {
		if sb.set && sb.mode != cert.Source {
			return fmt.Errorf("%s.%s is set but %s.source is %q: those settings would be ignored; remove them or change the source to %q",
				p, sb.key, p, cert.Source, sb.mode)
		}
	}

	// Names: exact names only, in every mode that lists any.
	var names localca.Names
	if len(cert.Names) > 0 || cert.Source == CertSourcePrivateCA || cert.Source == CertSourceACME {
		var err error
		if names, err = localca.ParseNames(cert.Names); err != nil {
			return fmt.Errorf("%s.names: %w", p, err)
		}
	}

	switch cert.Source {
	case CertSourcePrivateCA:
		return validatePrivateCA(p+".private_ca", cert.PrivateCA)
	case CertSourceBYO:
		if cert.BYO.CertFile == "" || cert.BYO.KeyFile == "" {
			return fmt.Errorf("%s.byo.cert_file and %s.byo.key_file are both required with source byo: name the certificate chain file and its private key file", p, p)
		}
	case CertSourceACME:
		return validateACME(p+".acme", cert.ACME, names)
	case CertSourceProxy:
		return validateProxyPeers(c.Server.HTTP.TrustedProxies)
	}
	return nil
}

func validatePrivateCA(p string, pc PrivateCAConfig) error {
	switch pc.RootKey {
	case "", CertRootKeyExport, CertRootKeyDiscard:
	default:
		return fmt.Errorf("%s.root_key is not a known mode: use %s (the default: the root key is written only to an encrypted export file) or %s (the root key is destroyed)",
			p, CertRootKeyExport, CertRootKeyDiscard)
	}
	leaf, renew, ca, err := pc.Lifetimes()
	if err != nil {
		return err
	}
	if renew >= leaf {
		return fmt.Errorf("%s.renew_before (%s) must be shorter than %s.leaf_lifetime (%s), or the certificate would be renewed the moment it is issued", p, renew, p, leaf)
	}
	if leaf >= ca {
		return fmt.Errorf("%s.leaf_lifetime (%s) must be shorter than %s.ca_lifetime (%s): a certificate cannot outlive the CA that signed it", p, leaf, p, ca)
	}
	return nil
}

func validateACME(p string, a ACMECertConfig, names localca.Names) error {
	hasDomain := slices.ContainsFunc(names.DNS(), func(n string) bool { return n != "localhost" })
	if !hasDomain {
		return fmt.Errorf("server.certificates.names must list the domain the ACME certificate is for (a real DNS name, not only localhost or IP addresses)")
	}
	if a.DirectoryURL != "" {
		// The URL is not echoed: it may carry credentials in its userinfo.
		u, err := url.Parse(a.DirectoryURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return fmt.Errorf("%s.directory_url must be an https URL of the ACME directory without a user name or password (leave it empty for Let's Encrypt)", p)
		}
	}
	if (a.EABKeyIDFile == "") != (a.EABHMACKeyFile == "") {
		return fmt.Errorf("%s.eab_key_id_file and %s.eab_hmac_key_file go together: external account binding needs both the key id and the HMAC key, or neither", p, p)
	}
	return nil
}

// validateProxyPeers checks server.http.trusted_proxies for source proxy: the
// cleartext listener will answer only these peers (ADR-126 section 2.7, answer
// proxy-peer-filter: enforce), so an empty list, an unparsable entry, or an entry
// that matches every address defeats the point and is refused.
func validateProxyPeers(proxies []string) error {
	const key = "server.http.trusted_proxies"
	if len(proxies) == 0 {
		return fmt.Errorf("server.certificates.source is proxy but %s is empty: list the address or network of every proxy or load balancer that is allowed to connect, because in proxy mode the server accepts cleartext connections only from them", key)
	}
	for _, e := range proxies {
		e = strings.TrimSpace(e)
		prefix, err := netip.ParsePrefix(e)
		if err != nil {
			addr, aerr := netip.ParseAddr(e)
			if aerr != nil {
				return fmt.Errorf("%s has an entry that is not an IP address or CIDR network (for example 10.0.0.5 or 10.0.0.0/24)", key)
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if prefix.Bits() == 0 {
			return fmt.Errorf("%s has an entry that matches every address (a /0 network): in proxy mode that would let any client connect in cleartext; list only your proxies", key)
		}
	}
	return nil
}
