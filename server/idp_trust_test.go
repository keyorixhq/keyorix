package main

import (
	"crypto/tls"
	"errors"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

func isCertVerificationErr(err error) bool {
	_, ok := errors.AsType[*tls.CertificateVerificationError](err)
	return ok
}

func TestLoadIdPTrust_EmptyIsSystemRootsOnly(t *testing.T) {
	cfg := &config.Config{}
	cfg.OIDC.Enabled = true
	cfg.OIDC.Issuers = []config.OIDCIssuerConfig{{Name: "k8s", Issuer: "https://k8s.example"}}
	cfg.SSO = ssoWith("corp", "https://idp.example")
	set, err := loadIdPTrust(cfg)
	require.NoError(t, err)
	assert.Equal(t, idpTrustSystem, set.issuers["https://k8s.example"].source)
	assert.Nil(t, set.issuers["https://k8s.example"].roots)
	assert.Equal(t, idpTrustSystem, set.providers["corp"].source)
	assert.Nil(t, set.providers["corp"].roots)
	assert.Empty(t, issuerRoots(set.issuers, map[string]string{"https://k8s.example": "x"}))
}

func TestLoadIdPTrust_DefaultAndPerEntryOverride(t *testing.T) {
	def := privateCAIdP(t).CAFile
	own := privateCAIdP(t).CAFile
	cfg := &config.Config{}
	cfg.IdentityProviders.CABundleFile = def
	cfg.OIDC.Enabled = true
	cfg.OIDC.Issuers = []config.OIDCIssuerConfig{
		{Name: "k8s", Issuer: "https://k8s.example"},
		{Name: "ci", Issuer: "https://ci.example", CABundleFile: own},
	}
	cfg.SSO = ssoWith("corp", "https://idp.example")
	cfg.SSO.Providers = append(cfg.SSO.Providers, config.SSOProviderConfig{Name: "lab", Issuer: "https://lab.example", CABundleFile: own})

	set, err := loadIdPTrust(cfg)
	require.NoError(t, err)
	for _, tc := range []struct {
		got        idpTrust
		source, at string
	}{
		{set.issuers["https://k8s.example"], idpTrustDefault, def},
		{set.issuers["https://ci.example"], idpTrustPerEntry, own},
		{set.providers["corp"], idpTrustDefault, def},
		{set.providers["lab"], idpTrustPerEntry, own},
	} {
		assert.Equal(t, tc.source, tc.got.source)
		assert.Equal(t, tc.at, tc.got.path)
		assert.NotNil(t, tc.got.roots)
	}
	assert.Same(t, set.issuers["https://ci.example"].roots, set.providers["lab"].roots, "one file is read once")
	assert.Contains(t, set.providers["corp"].describe(), "default bundle (identity_providers.ca_bundle_file "+def+") added to the system roots")
	assert.Contains(t, set.providers["lab"].describe(), "per-entry bundle")
	assert.NotContains(t, set.providers["lab"].describe(), "BEGIN CERTIFICATE")
}

// Start-up fails loudly naming the entry; a bad entry is never skipped.
func TestLoadIdPTrust_BadBundleFailsNamingTheEntry(t *testing.T) {
	noCert := writeTemp(t, "empty.pem", "not a certificate\n")
	missing := filepath.Join(t.TempDir(), "absent.pem")
	good := privateCAIdP(t).CAFile

	mk := func(mut func(*config.Config)) *config.Config {
		cfg := &config.Config{}
		cfg.OIDC.Enabled = true
		cfg.OIDC.Issuers = []config.OIDCIssuerConfig{{Name: "k8s", Issuer: "https://k8s.example"}}
		cfg.SSO = ssoWith("corp", "https://idp.example")
		mut(cfg)
		return cfg
	}
	for name, tc := range map[string]struct {
		cfg  *config.Config
		want []string
	}{
		"default unreadable": {mk(func(c *config.Config) { c.IdentityProviders.CABundleFile = missing }), []string{"identity_providers.ca_bundle_file", "cannot be read"}},
		"default no cert":    {mk(func(c *config.Config) { c.IdentityProviders.CABundleFile = noCert }), []string{"identity_providers.ca_bundle_file", "holds no certificate"}},
		"issuer entry":       {mk(func(c *config.Config) { c.OIDC.Issuers[0].CABundleFile = noCert }), []string{`oidc.issuers[0] ("k8s").ca_bundle_file`, "holds no certificate"}},
		"sso entry":          {mk(func(c *config.Config) { c.SSO.Providers[0].CABundleFile = missing }), []string{`sso.providers[0] ("corp").ca_bundle_file`, "cannot be read"}},
		"saml entry": {mk(func(c *config.Config) {
			c.SSO.Providers = append(c.SSO.Providers, config.SSOProviderConfig{Name: "adfs", Type: "saml", CABundleFile: good})
		}), []string{`sso.providers[1] ("adfs").ca_bundle_file is set on a SAML provider`}},
		"same issuer, two bundles": {mk(func(c *config.Config) {
			c.OIDC.Issuers = append(c.OIDC.Issuers, config.OIDCIssuerConfig{Name: "k8s-b", Issuer: "https://k8s.example/", CABundleFile: good})
		}), []string{`oidc.issuers[1] ("k8s-b")`, "more than once with different ca_bundle_file"}},
	} {
		t.Run(name, func(t *testing.T) {
			set, err := loadIdPTrust(tc.cfg)
			require.Error(t, err)
			assert.Nil(t, set)
			for _, w := range tc.want {
				assert.Contains(t, err.Error(), w)
			}
		})
	}

	// The default is checked even when no IdP section is enabled; a per-entry
	// bundle in a disabled section is not read.
	onlyDefault := &config.Config{}
	onlyDefault.IdentityProviders.CABundleFile = noCert
	_, err := loadIdPTrust(onlyDefault)
	require.Error(t, err)
	off := &config.Config{}
	off.OIDC.Issuers = []config.OIDCIssuerConfig{{Name: "k8s", CABundleFile: noCert}}
	_, err = loadIdPTrust(off)
	require.NoError(t, err)
}

// SSO discovery to an IdP behind a private CA: without a bundle the provider is
// skipped (the TLS chain does not verify); with the default or its own bundle it
// is usable.
func TestBuildSSOProviders_PrivateCAIdP_NeedsBundle(t *testing.T) {
	srv := privateCAIdP(t)
	base := &config.Config{SSO: ssoWith("corp", srv.URL)}

	_, err := discoverOIDCWith(ssoIdPHTTPClient(), srv.URL)
	require.Error(t, err)
	assert.True(t, isCertVerificationErr(err), "red must be the TLS verification failure, got %v", err)
	providers, _, n := buildSSOProviders(base.SSO)
	assert.Zero(t, n)
	assert.Nil(t, providers)

	for name, mut := range map[string]func(*config.Config){
		"default":   func(c *config.Config) { c.IdentityProviders.CABundleFile = srv.CAFile },
		"per entry": func(c *config.Config) { c.SSO.Providers[0].CABundleFile = srv.CAFile },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{SSO: ssoWith("corp", srv.URL)}
			mut(cfg)
			trust, err := loadIdPTrust(cfg)
			require.NoError(t, err)
			providers, resolver, n := buildSSOProvidersWithTrust(cfg.SSO, trust.providers)
			require.Equal(t, 1, n)
			require.Len(t, providers, 1)
			require.NotNil(t, resolver)
		})
	}
}

// Scope: the bundle goes only into the identity-provider clients built from
// it. Every other client in the process (the default client, a fresh transport
// as connectors and webhooks build them, the IdP client of an entry without a
// bundle) still refuses the private CA after the bundle has been loaded.
func TestIdPBundle_ScopedToIdPClients(t *testing.T) {
	srv := privateCAIdP(t)
	srv2 := privateCAIdP(t)
	cfg := &config.Config{SSO: ssoWith("corp", srv.URL)}
	cfg.SSO.Providers = append(cfg.SSO.Providers, config.SSOProviderConfig{Name: "other", Issuer: srv2.URL, ClientID: "id", RedirectURL: "https://keyorix.example/cb"})
	cfg.SSO.Providers[0].CABundleFile = srv.CAFile
	trust, err := loadIdPTrust(cfg)
	require.NoError(t, err)

	_, err = discoverOIDCWith(ssoIdPHTTPClientWithRoots(trust.providers["corp"].roots), srv.URL)
	require.NoError(t, err, "the entry with the bundle verifies")

	others := map[string]*http.Client{
		"http.DefaultClient":               http.DefaultClient,
		"fresh transport (connector-like)": {Transport: http.DefaultTransport.(*http.Transport).Clone()},
		"ssoIdPHTTPClient()":               ssoIdPHTTPClient(),
		"IdP entry without a bundle":       ssoIdPHTTPClientWithRoots(trust.providers["other"].roots),
	}
	for name, c := range others {
		t.Run(name, func(t *testing.T) {
			resp, err := c.Get(srv.URL + "/.well-known/openid-configuration")
			if resp != nil {
				_ = resp.Body.Close()
			}
			require.Error(t, err)
			assert.True(t, isCertVerificationErr(err), "got %v", err)
		})
	}
}

// admin validate / --posture: one trust line per IdP naming the bundle used and
// the TLS verdict, with no certificate content.
func TestProbeIdentityProviders_TrustLines(t *testing.T) {
	srv, lab := privateCAIdP(t), privateCAIdP(t)
	cfg := &config.Config{SSO: ssoWith("corp", srv.URL)}
	cfg.SSO.Providers = append(cfg.SSO.Providers, config.SSOProviderConfig{Name: "lab", Issuer: lab.URL, ClientID: "id", RedirectURL: "https://keyorix.example/cb", CABundleFile: lab.CAFile})
	cfg.OIDC.Enabled = true
	cfg.OIDC.Issuers = []config.OIDCIssuerConfig{{Name: "fed", Issuer: "https://fed.example", JWKSURI: srv.URL + "/jwks"}}

	res := probeIdentityProviders(cfg)
	require.Empty(t, res.Refusals)
	require.Len(t, res.Trust, 3, "%v", res.Trust)
	assert.Contains(t, res.Trust[0], `SSO provider "corp": trust: system roots only; TLS to 127.0.0.1`)
	assert.Contains(t, res.Trust[0], "chain NOT verified")
	assert.Contains(t, res.Trust[1], `SSO provider "lab": trust: per-entry bundle (ca_bundle_file `+lab.CAFile+`) added to the system roots`)
	assert.Contains(t, res.Trust[1], "chain verified")
	assert.Contains(t, res.Trust[2], `OIDC issuer "fed": trust: system roots only`)
	assert.Contains(t, res.Trust[2], "chain NOT verified")
	for _, l := range append(res.Trust, res.Findings...) {
		assert.NotContains(t, l, "BEGIN CERTIFICATE")
		assert.NotContains(t, l, "keyorix test private CA", "no certificate subject in the output")
	}

	cfg.IdentityProviders.CABundleFile = srv.CAFile
	res = probeIdentityProviders(cfg)
	require.Len(t, res.Trust, 3)
	assert.Contains(t, res.Trust[0], "default bundle")
	assert.Contains(t, res.Trust[0], "chain verified")
	assert.NotContains(t, res.Trust[0], "NOT")
	assert.Contains(t, res.Trust[2], `OIDC issuer "fed": trust: default bundle`)
	assert.NotContains(t, res.Trust[2], "NOT")

	cfg.IdentityProviders.CABundleFile = writeTemp(t, "bad.pem", "x")
	res = probeIdentityProviders(cfg)
	require.Len(t, res.Refusals, 1)
	assert.Contains(t, res.Refusals[0], "identity_providers.ca_bundle_file")
	assert.Empty(t, res.Trust, "nothing is contacted when boot would refuse the config")
}
