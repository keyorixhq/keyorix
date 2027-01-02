package main

import (
	"crypto/x509"
	"fmt"
	"strings"

	"github.com/keyorixhq/keyorix/internal/cabundle"
	"github.com/keyorixhq/keyorix/internal/config"
)

// Which bundle an identity-provider entry's requests trust (ADR-075 Decision 1).
const (
	idpTrustSystem   = "system roots only"
	idpTrustDefault  = "default bundle"
	idpTrustPerEntry = "per-entry bundle"
)

// idpTrust is the TLS trust one identity-provider entry uses for its discovery,
// JWKS and token requests. roots is nil for the system roots; otherwise it is
// the system roots plus the bundle (never the bundle alone).
type idpTrust struct {
	source string
	path   string
	roots  *x509.CertPool
}

// describe names the trust for `admin validate`: the source and the setting's
// path, never certificate content.
func (t idpTrust) describe() string {
	switch t.source {
	case idpTrustPerEntry:
		return fmt.Sprintf("per-entry bundle (ca_bundle_file %s) added to the system roots", t.path)
	case idpTrustDefault:
		return fmt.Sprintf("default bundle (identity_providers.ca_bundle_file %s) added to the system roots", t.path)
	}
	return idpTrustSystem
}

// idpTrustSet is the trust of every identity-provider entry the server will
// contact: machine-federation issuers by issuer URL, SSO providers by name.
type idpTrustSet struct {
	issuers   map[string]idpTrust
	providers map[string]idpTrust
}

// issuerRoots returns the non-system root pools by issuer, for the JWKS resolver.
func issuerRoots(trust map[string]idpTrust, issuers map[string]string) map[string]*x509.CertPool {
	roots := map[string]*x509.CertPool{}
	for issuer := range issuers {
		if t := trust[issuer]; t.roots != nil {
			roots[issuer] = t.roots
		}
	}
	return roots
}

// loadIdPTrust reads identity_providers.ca_bundle_file (whenever it is set) and
// the ca_bundle_file of every entry in an enabled oidc or sso section, each file
// once. Any unreadable file, or one with no certificate, is an error naming the
// setting and the entry: start-up stops rather than skipping the entry, the same
// fail-loud rule ADR-075 Decision 7 sets for structurally bad issuer config. Two
// entries of one section with the same issuer but different bundles are refused
// too: each section's JWKS resolver is keyed by issuer, so one of them would
// silently win. A ca_bundle_file on a SAML provider is refused, not ignored.
func loadIdPTrust(cfg *config.Config) (*idpTrustSet, error) {
	pools := map[string]*x509.CertPool{}
	load := func(setting, path string) (*x509.CertPool, error) {
		if p, ok := pools[path]; ok {
			return p, nil
		}
		certs, err := cabundle.Load(setting, path)
		if err != nil {
			return nil, err
		}
		p, err := cabundle.AddedToSystemRoots(certs)
		if err != nil {
			return nil, fmt.Errorf("%s (%s): %w", setting, path, err)
		}
		pools[path] = p
		return p, nil
	}
	def := idpTrust{source: idpTrustSystem}
	if path := cfg.IdentityProviders.CABundleFile; path != "" {
		p, err := load("identity_providers.ca_bundle_file", path)
		if err != nil {
			return nil, err
		}
		def = idpTrust{source: idpTrustDefault, path: path, roots: p}
	}
	entry := func(setting, path string) (idpTrust, error) {
		if path == "" {
			return def, nil
		}
		p, err := load(setting, path)
		if err != nil {
			return idpTrust{}, err
		}
		return idpTrust{source: idpTrustPerEntry, path: path, roots: p}, nil
	}

	set := &idpTrustSet{issuers: map[string]idpTrust{}, providers: map[string]idpTrust{}}
	var byIssuer map[string]string // issuer URL -> effective bundle path, per section
	sameIssuer := func(issuer, label string, t idpTrust) error {
		key := strings.TrimRight(issuer, "/")
		if prev, ok := byIssuer[key]; ok && prev != t.path {
			return fmt.Errorf("%s: issuer %q is configured more than once with different ca_bundle_file values; give every entry for one issuer the same bundle", label, issuer)
		}
		byIssuer[key] = t.path
		return nil
	}
	if cfg.OIDC.Enabled {
		byIssuer = map[string]string{}
		for i, iss := range cfg.OIDC.Issuers {
			label := fmt.Sprintf("oidc.issuers[%d] (%q)", i, iss.Name)
			t, err := entry(label+".ca_bundle_file", iss.CABundleFile)
			if err != nil {
				return nil, err
			}
			if err := sameIssuer(iss.Issuer, label, t); err != nil {
				return nil, err
			}
			set.issuers[iss.Issuer] = t
		}
	}
	if cfg.SSO.Enabled {
		byIssuer = map[string]string{}
		for i, pc := range cfg.SSO.Providers {
			label := fmt.Sprintf("sso.providers[%d] (%q)", i, pc.Name)
			if strings.EqualFold(pc.Type, "saml") {
				if pc.CABundleFile != "" {
					return nil, fmt.Errorf("%s.ca_bundle_file is set on a SAML provider; it applies to OIDC identity providers only (SAML metadata is read from idp_metadata_xml or idp_metadata_file), so remove it", label)
				}
				continue
			}
			t, err := entry(label+".ca_bundle_file", pc.CABundleFile)
			if err != nil {
				return nil, err
			}
			if err := sameIssuer(pc.Issuer, label, t); err != nil {
				return nil, err
			}
			set.providers[pc.Name] = t
		}
	}
	return set, nil
}
