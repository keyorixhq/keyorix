package mcp

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/keyorixhq/keyorix/internal/secretenv"
)

// CAFileEnv names the variable that points keyorix-mcp at a PEM CA file, the same
// name the keyorix CLI reads (--ca-file / KEYORIX_CA_FILE).
const CAFileEnv = "KEYORIX_CA_FILE"

// maxCAFileBytes bounds the CA file read (a CA bundle is a few KiB).
const maxCAFileBytes = 1 << 20

// unknownAuthorityHint is appended to a TLS verification failure so the operator
// learns which variable keyorix-mcp reads.
const unknownAuthorityHint = " (the server's certificate is not signed by a trusted CA: for a private CA set " + CAFileEnv + " to the PEM file of the CA)"

// SetCAFile makes the client trust exactly the certificates in the PEM file at path
// for the server's TLS certificate, instead of the system roots (a private-CA
// install). The file must be a regular file, at most 1 MiB, hold at least one
// certificate and no private key. On any error the client is left unchanged.
func (c *KeyorixClient) SetCAFile(path string) error {
	pool, err := loadCAPool(path)
	if err != nil {
		return err
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return errors.New("keyorix: http.DefaultTransport is not an *http.Transport")
	}
	tr := base.Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	c.hc.Transport = tr
	return nil
}

func loadCAPool(path string) (*x509.CertPool, error) {
	f, info, err := secretenv.OpenRegular(path, 0)
	if err != nil {
		if errors.Is(err, secretenv.ErrNotRegular) {
			return nil, fmt.Errorf("%s: %s is not a regular file", CAFileEnv, path)
		}
		return nil, fmt.Errorf("%s: cannot open CA file: %w", CAFileEnv, err)
	}
	defer f.Close() //nolint:errcheck
	// The CA file is the only trust anchor: refuse one that group or others can
	// write, as the CLI does (cli/internal/apiclient/ca_file.go).
	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		return nil, fmt.Errorf("%s: CA file %s has permissions %#o: writable by group or others, refusing to trust it; fix with chmod go-w %s", CAFileEnv, path, perm, path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCAFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s: read CA file %s: %w", CAFileEnv, path, err)
	}
	if len(data) > maxCAFileBytes {
		return nil, fmt.Errorf("%s: CA file %s is larger than %d bytes", CAFileEnv, path, maxCAFileBytes)
	}
	if strings.Contains(string(data), "PRIVATE KEY") {
		return nil, fmt.Errorf("%s: CA file %s contains a private key: pass the certificate only", CAFileEnv, path)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("%s: CA file %s holds no PEM certificate", CAFileEnv, path)
	}
	return pool, nil
}

// withCAHint adds the CA-variable hint to a TLS unknown-authority failure.
func withCAHint(err error) error {
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return fmt.Errorf("%w%s", err, unknownAuthorityHint)
	}
	return err
}
