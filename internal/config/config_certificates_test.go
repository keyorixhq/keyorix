package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	yaml "go.yaml.in/yaml/v4"
)

func certConfig(mut func(*Config)) *Config {
	c := &Config{}
	if mut != nil {
		mut(c)
	}
	return c
}

// TestValidateCertificates is the ADR-126 PR-3 rule table: each row is one refusal
// (or one accepted shape), with the words the operator reads.
func TestValidateCertificates(t *testing.T) {
	cases := []struct {
		name    string
		mut     func(*Config)
		wantErr string // substring; "" = valid
	}{
		{"absent block is valid", nil, ""},
		{"private-ca, loopback names", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"}}
		}, ""},
		{"private-ca, LAN name and ip", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"keyorix.lab.example", "10.20.0.5"}}
		}, ""},
		{"private-ca, answered values spelled out", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"keyorix.lab.example"},
				PrivateCA: PrivateCAConfig{LeafLifetime: "90d", RenewBefore: "30d", CALifetime: "5y", RootKey: "export"}}
		}, ""},
		{"private-ca, explicit discard", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"keyorix.lab.example"},
				PrivateCA: PrivateCAConfig{RootKey: "discard"}}
		}, ""},
		{"private-ca, short test lifetimes", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"},
				PrivateCA: PrivateCAConfig{LeafLifetime: "2m", RenewBefore: "1m"}}
		}, ""},

		{"block without source", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Names: []string{"keyorix.lab.example"}}
		}, "source is empty"},
		{"unknown source", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: "self-signed", Names: []string{"keyorix.lab.example"}}
		}, "not a known mode"},
		{"private-ca with no names", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA}
		}, "no server names are configured"},
		{"wildcard name", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"*.example.com"}}
		}, "wildcard or suffix"},
		{"suffix name", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{".example.com"}}
		}, "wildcard or suffix"},
		{"bare star", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"*"}}
		}, "wildcard or suffix"},
		{"wildcard name under byo", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourceBYO, Names: []string{"*.example.com"},
				BYO: BYOCertConfig{CertFile: "a.crt", KeyFile: "a.key"}}
		}, "wildcard or suffix"},
		{"unspecified address as a name", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"0.0.0.0"}}
		}, "names"},
		{"loopback mixed with a real name", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost", "keyorix.lab.example"}}
		}, "loopback names"},
		{"unknown root_key", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"},
				PrivateCA: PrivateCAConfig{RootKey: "keep"}}
		}, "private_ca.root_key is not a known mode"},
		{"unparsable lifetime", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"},
				PrivateCA: PrivateCAConfig{LeafLifetime: "ninety days"}}
		}, "leaf_lifetime is not a valid duration"},
		{"zero lifetime", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"},
				PrivateCA: PrivateCAConfig{CALifetime: "0d"}}
		}, "ca_lifetime must be longer than zero"},
		{"absurd lifetime", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"},
				PrivateCA: PrivateCAConfig{CALifetime: "9000000y"}}
		}, "ca_lifetime is not a valid duration"},
		{"renew_before not shorter than leaf", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"},
				PrivateCA: PrivateCAConfig{LeafLifetime: "20d"}} // default renew_before is 30d
		}, "renew_before"},
		{"leaf outlives the CA", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"},
				PrivateCA: PrivateCAConfig{CALifetime: "60d"}}
		}, "cannot outlive the CA"},
		{"private_ca settings under byo", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourceBYO, BYO: BYOCertConfig{CertFile: "a", KeyFile: "b"},
				PrivateCA: PrivateCAConfig{RootKey: "discard"}}
		}, "would be ignored"},

		{"byo with paths", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourceBYO, Names: []string{"keyorix.corp.example"},
				BYO: BYOCertConfig{CertFile: "certs/server.crt", KeyFile: "certs/server.key", CABundleFile: "certs/ca.pem"}}
		}, ""},
		{"byo without cert_file", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourceBYO, BYO: BYOCertConfig{KeyFile: "k"}}
		}, "byo.cert_file and"},
		{"byo without key_file", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourceBYO, BYO: BYOCertConfig{CertFile: "c"}}
		}, "byo.key_file are both required"},
		{"byo without any paths", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourceBYO}
		}, "both required"},

		{"acme with a domain", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourceACME, Names: []string{"keyorix.example.com"}}
		}, ""},
		{"acme with an internal directory and EAB", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourceACME, Names: []string{"keyorix.corp.example"},
				ACME: ACMECertConfig{DirectoryURL: "https://ca.corp.example/acme/directory", EABKeyIDFile: "kid", EABHMACKeyFile: "hmac"}}
		}, ""},
		{"acme without a domain", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourceACME}
		}, "no server names are configured"},
		{"acme with only localhost", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourceACME, Names: []string{"localhost"}}
		}, "the domain the ACME certificate is for"},
		{"acme with only an ip", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourceACME, Names: []string{"203.0.113.7"}}
		}, "the domain the ACME certificate is for"},
		{"acme directory over http", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourceACME, Names: []string{"keyorix.example.com"},
				ACME: ACMECertConfig{DirectoryURL: "http://ca.corp.example/dir"}}
		}, "directory_url must be an https URL"},
		{"acme directory with credentials", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourceACME, Names: []string{"keyorix.example.com"},
				ACME: ACMECertConfig{DirectoryURL: "https://user:pw@ca.corp.example/dir"}}
		}, "without a user name or password"},
		{"acme EAB key id without hmac", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourceACME, Names: []string{"keyorix.example.com"},
				ACME: ACMECertConfig{EABKeyIDFile: "kid"}}
		}, "go together"},

		{"proxy with an allowlist", func(c *Config) {
			c.Server.HTTP.TrustedProxies = []string{"10.0.0.5", "10.1.0.0/16", "fd00::/8"}
			c.Server.Certificates = CertificatesConfig{Source: CertSourceProxy}
		}, ""},
		{"proxy without an allowlist", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourceProxy}
		}, "trusted_proxies is empty"},
		{"proxy with a bad entry", func(c *Config) {
			c.Server.HTTP.TrustedProxies = []string{"load-balancer"}
			c.Server.Certificates = CertificatesConfig{Source: CertSourceProxy}
		}, "not an IP address or CIDR"},
		{"proxy allowing every IPv4 peer", func(c *Config) {
			c.Server.HTTP.TrustedProxies = []string{"0.0.0.0/0"}
			c.Server.Certificates = CertificatesConfig{Source: CertSourceProxy}
		}, "matches every address"},
		{"proxy allowing every IPv6 peer", func(c *Config) {
			c.Server.HTTP.TrustedProxies = []string{"10.0.0.5", "::/0"}
			c.Server.Certificates = CertificatesConfig{Source: CertSourceProxy}
		}, "matches every address"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateCertificatesSection(certConfig(tc.mut))
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

// The refusal must not echo values that could be secrets.
func TestValidateCertificates_DoesNotEchoDirectoryURL(t *testing.T) {
	c := certConfig(func(c *Config) {
		c.Server.Certificates = CertificatesConfig{Source: CertSourceACME, Names: []string{"keyorix.example.com"},
			ACME: ACMECertConfig{DirectoryURL: "https://user:hunter2@ca.corp.example/dir"}}
	})
	err := validateCertificatesSection(c)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "hunter2")
}

func TestValidateCertificates_RunsInValidate(t *testing.T) {
	// Start from a config that validates today (the shipped dev config), so the
	// only failing step is the certificates one.
	abs, err := filepath.Abs("../../configs/dev.yaml")
	require.NoError(t, err)
	c, err := Load(abs)
	require.NoError(t, err)
	require.NoError(t, c.Validate())

	c.Server.Certificates = CertificatesConfig{Source: "bogus"}
	err = c.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "server.certificates.source")

	c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"}}
	require.NoError(t, c.Validate())
}

func TestPrivateCAConfig_Defaults(t *testing.T) {
	var p PrivateCAConfig
	assert.Equal(t, CertRootKeyExport, p.EffectiveRootKey(), "an absent root_key is export, never discard")
	leaf, renew, ca, err := p.Lifetimes()
	require.NoError(t, err)
	assert.Equal(t, 90*24*time.Hour, leaf)
	assert.Equal(t, 30*24*time.Hour, renew)
	assert.Equal(t, 5*365*24*time.Hour, ca)

	p = PrivateCAConfig{LeafLifetime: "2m", RenewBefore: "1m", CALifetime: "1y", RootKey: "discard"}
	leaf, renew, ca, err = p.Lifetimes()
	require.NoError(t, err)
	assert.Equal(t, 2*time.Minute, leaf)
	assert.Equal(t, time.Minute, renew)
	assert.Equal(t, 365*24*time.Hour, ca)
	assert.Equal(t, CertRootKeyDiscard, p.EffectiveRootKey())
}

// A file that spells the whole block loads into the struct, and a typo inside it
// is refused by the strict loader like every other block.
func TestLoad_CertificatesBlock(t *testing.T) {
	write := func(body string) string {
		p := filepath.Join(t.TempDir(), "keyorix.yaml")
		require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
		return p
	}
	full := strings.Join([]string{
		"server:",
		"  certificates:",
		"    source: private-ca",
		"    names:",
		"      - keyorix.lab.example",
		"      - 10.20.0.5",
		"    private_ca:",
		"      leaf_lifetime: 90d",
		"      renew_before: 30d",
		"      ca_lifetime: 5y",
		"      root_key: export",
		"      root_key_export_path: /media/usb/keyorix-root.enc",
		"      root_key_passphrase_file: /etc/keyorix/ca-pass",
		"      export_ca_file: /etc/keyorix/ca.pem",
		"",
	}, "\n")
	cfg, err := Load(write(full))
	require.NoError(t, err)
	got := cfg.Server.Certificates
	assert.Equal(t, CertSourcePrivateCA, got.Source)
	assert.Equal(t, []string{"keyorix.lab.example", "10.20.0.5"}, got.Names)
	assert.Equal(t, "/media/usb/keyorix-root.enc", got.PrivateCA.RootKeyExportPath)
	assert.Equal(t, "/etc/keyorix/ca.pem", got.PrivateCA.ExportCAFile)

	_, err = Load(write("server:\n  certificates:\n    source: private-ca\n    nmaes: [x]\n"))
	require.Error(t, err, "a misspelled key inside server.certificates must be refused")
	assert.Contains(t, err.Error(), "nmaes")
}

// An empty block must round-trip as absent: Save must not write "certificates:"
// into a config that never had one.
func TestSave_AbsentCertificatesBlockStaysAbsent(t *testing.T) {
	out, err := yaml.Marshal(&Config{})
	require.NoError(t, err)
	assert.NotContains(t, string(out), "certificates")
}
