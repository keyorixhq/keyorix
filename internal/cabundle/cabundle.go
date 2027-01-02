// Package cabundle reads an operator-supplied PEM CA bundle: the one loader
// behind every `ca_bundle_file` setting (server.certificates.byo.ca_bundle_file,
// identity_providers.ca_bundle_file and the per-entry overrides on
// oidc.issuers[] and sso.providers[]).
//
// Load only reads and parses. Whether the certificates replace the system roots
// (the byo server-certificate check) or are added to them (requests to an
// identity provider, AddedToSystemRoots) is the caller's choice. Nothing here
// changes the process-wide trust store: every pool is a fresh value handed to
// the one client or validator that asked for it.
package cabundle

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"

	"github.com/keyorixhq/keyorix/internal/secretenv"
)

// MaxSize bounds the bundle read, like tlsreload's pair files.
const MaxSize = 1 << 20

// Load reads the PEM file at path and returns its CERTIFICATE blocks. setting
// is the config key the path came from; every error names it and the path
// (never the file's content). A missing or unreadable file, one larger than
// MaxSize, a CERTIFICATE block that does not parse, and a file with no
// certificate at all are all refused: a bundle that trusts nothing is a
// misconfiguration, not an empty setting. Other PEM block types are skipped.
func Load(setting, path string) ([]*x509.Certificate, error) {
	f, _, err := secretenv.OpenRegular(path, 0)
	if err != nil {
		return nil, fmt.Errorf("%s cannot be read: %w", setting, err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil || len(raw) > MaxSize {
		return nil, fmt.Errorf("%s (%s) cannot be read or is larger than %d bytes", setting, path, MaxSize)
	}
	var certs []*x509.Certificate
	for block, rest := pem.Decode(raw); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s (%s) holds a certificate that cannot be read: %w", setting, path, err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%s (%s) holds no certificate: put your organisation's root (and intermediate) CA certificates in it as PEM, or leave it empty to use the system CA store", setting, path)
	}
	return certs, nil
}

// Pool returns a pool holding exactly certs (the bundle replaces the system roots).
func Pool(certs []*x509.Certificate) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	return pool
}

// systemCertPool is x509.SystemCertPool; tests replace it to prove the bundle is
// added to what it returns.
var systemCertPool = x509.SystemCertPool

// AddedToSystemRoots returns a new pool holding this machine's system roots plus
// certs. x509.SystemCertPool hands back a copy, so the shared system pool other
// clients use is never modified. A system store that cannot be read is an error
// rather than a silent bundle-only pool: "added to" must not quietly become
// "replaces".
func AddedToSystemRoots(certs []*x509.Certificate) (*x509.CertPool, error) {
	pool, err := systemCertPool()
	if err != nil {
		return nil, fmt.Errorf("the system CA store cannot be read, so the bundle cannot be added to it: %w", err)
	}
	for _, c := range certs {
		pool.AddCert(c)
	}
	return pool, nil
}
