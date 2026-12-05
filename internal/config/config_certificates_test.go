package config

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/rules"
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
		{"wildcard name under acme", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourceACME, Names: []string{"*.example.com"}}
		}, "wildcard or suffix"},
		{"unspecified address as a name", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"0.0.0.0"}}
		}, "not an address a client can connect to"},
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
		}, "renew_before (720h0m0s) must be shorter than"},
		{"renew_before equal to leaf", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"},
				PrivateCA: PrivateCAConfig{LeafLifetime: "30d", RenewBefore: "30d"}}
		}, "renew_before (720h0m0s) must be shorter than"},
		{"leaf outlives the CA", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"},
				PrivateCA: PrivateCAConfig{CALifetime: "60d"}}
		}, "cannot outlive the CA"},
		{"leaf equal to the CA", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"},
				PrivateCA: PrivateCAConfig{LeafLifetime: "60d", CALifetime: "60d"}}
		}, "cannot outlive the CA"},
		{"leaf at the 398-day cap", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"},
				PrivateCA: PrivateCAConfig{LeafLifetime: "398d"}}
		}, ""},
		{"leaf over the 398-day cap", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"},
				PrivateCA: PrivateCAConfig{LeafLifetime: "399d"}}
		}, "leaf_lifetime (399d) is longer than the maximum of 398 days"},
		{"leaf over the cap in Go syntax", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"},
				PrivateCA: PrivateCAConfig{LeafLifetime: "9553h"}} // 398d is 9552h
		}, "is longer than the maximum of 398 days"},
		{"leaf over the cap in years", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"},
				PrivateCA: PrivateCAConfig{LeafLifetime: "2y"}}
		}, "is longer than the maximum of 398 days"},
		{"ca at the 36500-day bound", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"},
				PrivateCA: PrivateCAConfig{CALifetime: "36500d"}}
		}, ""},
		{"ca over the 36500-day bound", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"},
				PrivateCA: PrivateCAConfig{CALifetime: "36501d"}}
		}, "ca_lifetime is not a valid duration"},
		{"ca at the 100-year bound", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"},
				PrivateCA: PrivateCAConfig{CALifetime: "100y"}}
		}, ""},
		{"ca over the 100-year bound", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"},
				PrivateCA: PrivateCAConfig{CALifetime: "101y"}}
		}, "ca_lifetime is not a valid duration"},
		{"ca over the 100-year bound in Go syntax", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"},
				PrivateCA: PrivateCAConfig{CALifetime: "1000000h"}} // about 114 years
		}, "ca_lifetime is not a valid duration"},
		{"discard with an export path", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"},
				PrivateCA: PrivateCAConfig{RootKey: "discard", RootKeyExportPath: "/media/usb/root.enc"}}
		}, "root_key_export_path is set but"},
		{"discard with a passphrase file", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"},
				PrivateCA: PrivateCAConfig{RootKey: "discard", RootKeyPassphraseFile: "/etc/keyorix/ca-pass"}}
		}, "root_key_passphrase_file is set but"},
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
		{"byo with paths but no names", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourceBYO, BYO: BYOCertConfig{CertFile: "a", KeyFile: "b"}}
		}, "server.certificates.names"},

		{"acme with a domain", func(c *Config) {
			c.Server.HTTP = ServerInstanceConfig{Enabled: true, TLS: TLSConfig{Enabled: true}}
			c.Server.Certificates = CertificatesConfig{Source: CertSourceACME, Names: []string{"keyorix.example.com"}}
		}, ""},
		{"acme with an internal directory and EAB", func(c *Config) {
			c.Server.HTTP = ServerInstanceConfig{Enabled: true, TLS: TLSConfig{Enabled: true}}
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
		{"acme EAB hmac without key id", func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: CertSourceACME, Names: []string{"keyorix.example.com"},
				ACME: ACMECertConfig{EABHMACKeyFile: "hmac"}}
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
		// The runtime matcher (server/middleware parseCIDRs) keeps a mapped prefix of
		// 96 bits or more as is, and net.IPNet.Contains then applies only its last
		// 32 bits to an IPv4 client: ::ffff:0.0.0.0/96 is 0.0.0.0/0.
		{"proxy allowing every IPv4 peer in mapped form", func(c *Config) {
			c.Server.HTTP.TrustedProxies = []string{"::ffff:0.0.0.0/96"}
			c.Server.Certificates = CertificatesConfig{Source: CertSourceProxy}
		}, "matches every address"},
		{"proxy allowing every IPv4 peer in short mapped form", func(c *Config) {
			c.Server.HTTP.TrustedProxies = []string{"10.0.0.5", "::ffff:0:0/96"}
			c.Server.Certificates = CertificatesConfig{Source: CertSourceProxy}
		}, "matches every address"},
		{"proxy allowing every IPv4 peer in mapped /0 form", func(c *Config) {
			c.Server.HTTP.TrustedProxies = []string{"::ffff:0.0.0.0/0"}
			c.Server.Certificates = CertificatesConfig{Source: CertSourceProxy}
		}, "matches every address"},
		{"proxy allowing every IPv4 peer with two halves", func(c *Config) {
			c.Server.HTTP.TrustedProxies = []string{"0.0.0.0/1", "128.0.0.0/1"}
			c.Server.Certificates = CertificatesConfig{Source: CertSourceProxy}
		}, "together match every IPv4 address"},
		{"proxy allowing every IPv4 peer with mixed spellings", func(c *Config) {
			c.Server.HTTP.TrustedProxies = []string{"::ffff:0.0.0.0/97", "128.0.0.0/2", "192.0.0.0/2"}
			c.Server.Certificates = CertificatesConfig{Source: CertSourceProxy}
		}, "together match every IPv4 address"},
		{"proxy allowing every IPv6 peer with two halves", func(c *Config) {
			c.Server.HTTP.TrustedProxies = []string{"::/1", "8000::/1"}
			c.Server.Certificates = CertificatesConfig{Source: CertSourceProxy}
		}, "together match every IPv6 address"},
		{"proxy with two IPv4 halves and a gap", func(c *Config) {
			c.Server.HTTP.TrustedProxies = []string{"0.0.0.0/1", "128.0.0.0/2", "224.0.0.0/3"}
			c.Server.Certificates = CertificatesConfig{Source: CertSourceProxy}
		}, ""},
		{"proxy with mapped single address and mapped network", func(c *Config) {
			c.Server.HTTP.TrustedProxies = []string{"::ffff:10.0.0.5", "::ffff:10.1.0.0/112", "::ffff:10.2.0.0/16"}
			c.Server.Certificates = CertificatesConfig{Source: CertSourceProxy}
		}, ""},
		{"proxy with a mapped prefix that has no IPv4 meaning", func(c *Config) {
			c.Server.HTTP.TrustedProxies = []string{"::ffff:10.0.0.0/80"}
			c.Server.Certificates = CertificatesConfig{Source: CertSourceProxy}
		}, "no IPv4 meaning"},
		{"proxy with a zoned address", func(c *Config) {
			c.Server.HTTP.TrustedProxies = []string{"fe80::1%eth0"}
			c.Server.Certificates = CertificatesConfig{Source: CertSourceProxy}
		}, "IPv6 zone"},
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

// validateProxyPeers must judge an entry by the network the runtime matcher
// builds, not by its text. The oracle is the runtime's own pipeline for a CIDR
// entry (server/middleware parseCIDRs: rules.NormalizeIPv4MappedCIDR, then
// net.ParseCIDR and net.IPNet.Contains): a single entry whose runtime network
// holds both the lowest and the highest address of a family matches every peer
// of it and must be refused; one the runtime drops must be refused too.
// An operator with many trusted_proxies entries must be told which one is wrong.
func TestValidateProxyPeers_NamesTheOffendingEntry(t *testing.T) {
	for _, bad := range []string{"10.0.0.0/33", "fe80::1%eth0", "::ffff:10.0.0.0/80", "0.0.0.0/0"} {
		err := validateProxyPeers([]string{"192.0.2.10", bad})
		require.Error(t, err, bad)
		assert.Contains(t, err.Error(), fmt.Sprintf("%q", bad))
	}
}

func TestValidateProxyPeers_AgreesWithRuntimeMatcher(t *testing.T) {
	entries := []string{
		"0.0.0.0/0", "::/0", "0.0.0.0/1", "128.0.0.0/1", "10.0.0.0/8",
		"::ffff:0.0.0.0/96", "::ffff:0:0/96", "::ffff:0.0.0.0/97", "::ffff:0.0.0.0/0",
		"::ffff:10.0.0.0/104", "::ffff:10.0.0.0/8", "::ffff:10.0.0.0/32", "::ffff:10.0.0.0/80",
		"::ffff:0.0.0.0/128", "::/96", "::/1", "fd00::/8", "64:ff9b::/96",
	}
	probes := [][2]net.IP{
		{net.ParseIP("0.0.0.0"), net.ParseIP("255.255.255.255")},
		{net.ParseIP("::"), net.ParseIP("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")},
	}
	for _, e := range entries {
		t.Run(e, func(t *testing.T) {
			err := validateProxyPeers([]string{e})
			canon, nerr := rules.NormalizeIPv4MappedCIDR(e)
			if nerr != nil {
				require.Error(t, err, "the runtime drops %q, so the validator must refuse it", e)
				return
			}
			_, n, perr := net.ParseCIDR(canon)
			require.NoError(t, perr)
			matchesAll := false
			for _, pr := range probes {
				matchesAll = matchesAll || (n.Contains(pr[0]) && n.Contains(pr[1]))
			}
			if matchesAll {
				require.Error(t, err, "the runtime network of %q matches every peer of a family", e)
				assert.Contains(t, err.Error(), "matches every address")
			} else {
				require.NoError(t, err, "the runtime network of %q is a real allowlist", e)
			}
		})
	}
}

// Outside private-ca the wildcard refusal must not talk about the private CA.
func TestValidateCertificates_WildcardMessageNamesNoCAOutsidePrivateCA(t *testing.T) {
	for _, src := range []string{CertSourceBYO, CertSourceACME} {
		c := certConfig(func(c *Config) {
			c.Server.Certificates = CertificatesConfig{Source: src, Names: []string{"*.example.com"},
				BYO: BYOCertConfig{CertFile: "a.crt", KeyFile: "a.key"}}
			if src != CertSourceBYO {
				c.Server.Certificates.BYO = BYOCertConfig{}
			}
		})
		err := validateCertificatesSection(c)
		require.Error(t, err, src)
		assert.Contains(t, err.Error(), `"*.example.com"`, src)
		assert.NotContains(t, err.Error(), "private CA", src)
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

	// private-ca serves both listeners (ADR-126 PR-4): the dev config has TLS
	// off, so the step refuses it, and accepts it with TLS on and no cert files.
	c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"}}
	err = c.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "server.http.tls.enabled is false")
	c.Server.HTTP.TLS = TLSConfig{Enabled: true}
	c.Server.GRPC.TLS = TLSConfig{Enabled: true}
	require.NoError(t, c.Validate())
}

// TestValidatePrivateCAListeners: with source private-ca every enabled listener
// must have TLS on and auto_cert off; a disabled listener is not judged, and the
// listener cert_file/key_file are not required.
func TestValidatePrivateCAListeners(t *testing.T) {
	base := func() *Config {
		c := &Config{}
		c.Server.Certificates = CertificatesConfig{Source: CertSourcePrivateCA, Names: []string{"localhost"}}
		c.Server.HTTP = ServerInstanceConfig{Enabled: true, TLS: TLSConfig{Enabled: true}}
		c.Server.GRPC = ServerInstanceConfig{Enabled: true, TLS: TLSConfig{Enabled: true}}
		return c
	}
	require.NoError(t, validatePrivateCAListeners(base()))

	c := base()
	c.Server.GRPC.TLS.Enabled = false
	require.ErrorContains(t, validatePrivateCAListeners(c), "server.grpc.tls.enabled is false")
	c.Server.GRPC.Enabled = false
	require.NoError(t, validatePrivateCAListeners(c), "a disabled listener serves nothing")

	c = base()
	c.Server.HTTP.TLS.AutoCert = true
	require.ErrorContains(t, validatePrivateCAListeners(c), "server.http.tls.auto_cert is on")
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

// TestProxyPeerPrefixes: the proxy-mode peer filter (ADR-126 2.7) matches a
// peer against the networks ProxyPeerPrefixes returns, judged exactly as
// validateProxyPeers judges them: an IPv4-mapped entry is its IPv4 network, and
// everything validateProxyPeers refuses is refused here too, so the filter can
// never start with a list Validate would reject.
func TestProxyPeerPrefixes(t *testing.T) {
	prefixes, err := ProxyPeerPrefixes([]string{" 10.0.0.5 ", "::ffff:172.20.0.0/112", "fd00::/8"})
	require.NoError(t, err)
	contains := func(addr string) bool {
		a := netip.MustParseAddr(addr).Unmap()
		for _, p := range prefixes {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	for addr, want := range map[string]bool{
		"10.0.0.5": true, "::ffff:10.0.0.5": true, "10.0.0.6": false,
		"172.20.1.2": true, "172.21.0.1": false,
		"fd00::1": true, "fe80::1": false, "203.0.113.7": false,
	} {
		assert.Equal(t, want, contains(addr), addr)
	}
	for _, bad := range [][]string{nil, {}, {"0.0.0.0/0"}, {"0.0.0.0/1", "128.0.0.0/1"}, {"not-an-ip"}, {"fe80::1%eth0"}} {
		_, err := ProxyPeerPrefixes(bad)
		require.Error(t, err, "%q", bad)
		assert.Equal(t, validateProxyPeers(bad).Error(), err.Error(), "ProxyPeerPrefixes and validateProxyPeers must refuse with the same words")
	}
}
