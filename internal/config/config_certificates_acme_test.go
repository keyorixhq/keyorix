package config

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// acmeBase is a source acme config the ADR-126 PR-11 rules accept: an HTTPS
// listener (it answers TLS-ALPN-01 and serves the certificate) and one domain.
func acmeBase() *Config {
	c := &Config{}
	c.Server.HTTP = ServerInstanceConfig{Enabled: true, Port: "443", TLS: TLSConfig{Enabled: true}}
	c.Server.Certificates = CertificatesConfig{Source: CertSourceACME, Names: []string{"demo.keyorix.com"}}
	return c
}

// TestValidateACME_Rules is the ADR-126 2.6 / 2.14 acme row: each case is one
// start-up refusal (or one accepted shape) with the words the operator reads.
func TestValidateACME_Rules(t *testing.T) {
	cases := []struct {
		name    string
		mut     func(*Config)
		wantErr string // substring; "" = valid
	}{
		{"one public domain on 443", nil, ""},
		{"two domains, grpc with TLS", func(c *Config) {
			c.Server.Certificates.Names = []string{"demo.keyorix.com", "api.keyorix.com"}
			c.Server.GRPC = ServerInstanceConfig{Enabled: true, TLS: TLSConfig{Enabled: true}}
		}, ""},
		{"legacy domains that are all in names", func(c *Config) {
			c.Server.HTTP.TLS.Domains = []string{"demo.keyorix.com"}
		}, ""},
		{"email", func(c *Config) { c.Server.Certificates.ACME.Email = "ops@keyorix.com" }, ""},

		{"a legacy domain not in names", func(c *Config) {
			c.Server.HTTP.TLS.Domains = []string{"demo.keyorix.com", "other.keyorix.com"}
		}, `"other.keyorix.com", which is not in server.certificates.names`},
		{"an IP address in names", func(c *Config) {
			c.Server.Certificates.Names = []string{"demo.keyorix.com", "203.0.113.7"}
		}, `"203.0.113.7" cannot be in an ACME certificate`},
		{"localhost beside a domain", func(c *Config) {
			c.Server.Certificates.Names = []string{"demo.keyorix.com", "localhost"}
		}, `"localhost" cannot be in an ACME certificate`},
		{"a single-label name", func(c *Config) {
			c.Server.Certificates.Names = []string{"demo.keyorix.com", "keyorix"}
		}, `"keyorix" cannot be in an ACME certificate`},
		{"http listener off", func(c *Config) { c.Server.HTTP.Enabled = false }, "server.http.enabled is false"},
		{"http TLS off", func(c *Config) { c.Server.HTTP.TLS.Enabled = false }, "server.http.tls.enabled is false"},
		{"legacy auto_cert beside source acme", func(c *Config) { c.Server.HTTP.TLS.AutoCert = true }, "server.http.tls.auto_cert is on"},
		{"grpc without TLS", func(c *Config) {
			c.Server.GRPC = ServerInstanceConfig{Enabled: true}
		}, "server.grpc.tls.enabled is false"},
		{"email with a scheme", func(c *Config) { c.Server.Certificates.ACME.Email = "mailto:ops@keyorix.com" }, "acme.email"},
		{"email without an at sign", func(c *Config) { c.Server.Certificates.ACME.Email = "ops" }, "acme.email"},
		{"two emails", func(c *Config) { c.Server.Certificates.ACME.Email = "a@keyorix.com,b@keyorix.com" }, "acme.email"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := acmeBase()
			if tc.mut != nil {
				tc.mut(c)
			}
			err := validateCertificatesSection(c)
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

// TestValidateACMEDirectoryForProfile: the air-gapped build refuses the public
// ACME directories (an empty directory_url means Let's Encrypt) and accepts an
// internal one (ADR-126 2.6, ADR-125 design point 7). The default build
// accepts every https directory.
func TestValidateACMEDirectoryForProfile(t *testing.T) {
	cases := []struct {
		url    string
		public bool
	}{
		{"", true},
		{"https://acme-v02.api.letsencrypt.org/directory", true},
		{"https://acme-staging-v02.api.letsencrypt.org/directory", true},
		{"https://ACME-V02.API.LETSENCRYPT.ORG./directory", true},
		{"https://acme.zerossl.com/v2/DV90", true},
		{"https://dv.acme-v02.api.pki.goog/directory", true},
		{"https://api.buypass.com/acme/directory", true},
		{"https://acme.ssl.com/sslcom-dv-ecc", true},
		{"https://acme.digicert.com/v2/acme/directory/", true},
		{"https://acme.sectigo.com/v2/DV", true},
		{"https://ca.corp.example/acme/acme/directory", false},
		{"https://letsencrypt.org.corp.example/directory", false},
		{"https://step-ca.internal:9000/acme/acme/directory", false},
	}
	for _, tc := range cases {
		t.Run(tc.url, func(t *testing.T) {
			a := ACMECertConfig{DirectoryURL: tc.url}
			require.NoError(t, validateACMEDirectoryForProfile(a, false), "the default build accepts every directory")
			err := validateACMEDirectoryForProfile(a, true)
			if !tc.public {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrPublicACMEInAirgapBuild)
			assert.Contains(t, err.Error(), "server.certificates.acme.directory_url")
		})
	}
}

// TestValidate_ACMESourceNeedsNoListenerFiles: with source acme the listeners'
// certificate comes from the ACME source, so Validate must not ask for the
// listener cert_file/key_file (it asked for them before PR-11).
func TestValidate_ACMESourceNeedsNoListenerFiles(t *testing.T) {
	abs, err := filepath.Abs("../../configs/dev.yaml")
	require.NoError(t, err)
	c, err := Load(abs)
	require.NoError(t, err)
	require.NoError(t, c.Validate())

	c.Server.HTTP.TLS = TLSConfig{Enabled: true}
	c.Server.GRPC.TLS = TLSConfig{Enabled: true}
	c.Server.Certificates = CertificatesConfig{Source: CertSourceACME, Names: []string{"demo.keyorix.com"}}
	require.NoError(t, c.Validate())
}
