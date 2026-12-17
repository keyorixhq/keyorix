package httpsafe

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

// maxCAFileBytes bounds how much of a CA file is read. A PEM bundle of every public root is well
// under 1 MiB; anything larger is not a CA file.
const maxCAFileBytes = 1 << 20

// LoadCAPool reads a PEM CA/certificate file into a new x509.CertPool holding ONLY that file's
// certificates (curl --cacert semantics): naming a CA file narrows trust to it, it never widens
// trust. A migrate-owned copy of cli/internal/apiclient.LoadCAPool's checks (module boundary): it
// fails closed when the file is missing, not a regular file, larger than maxCAFileBytes, holds no
// certificate, holds a private key, or is writable by group or others (anyone who can write it can
// make this tool trust their server).
func LoadCAPool(path string) (*x509.CertPool, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-supplied CA file path, a CLI flag or env var, not network input
	if err != nil {
		return nil, fmt.Errorf("read CA file: %w", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("read CA file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("CA file %s is not a regular file", path)
	}
	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		return nil, fmt.Errorf("CA file %s has permissions %#o: writable by group or others, refusing to trust it; fix with chmod go-w %s", path, perm, path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCAFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read CA file: %w", err)
	}
	if len(data) > maxCAFileBytes {
		return nil, fmt.Errorf("CA file %s is larger than %d bytes", path, maxCAFileBytes)
	}

	pool := x509.NewCertPool()
	found := 0
	for rest := data; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if strings.Contains(block.Type, "PRIVATE KEY") {
			return nil, fmt.Errorf("CA file %s contains a private key (%s): pass the certificate only", path, block.Type)
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("CA file %s: parse certificate: %w", path, err)
		}
		pool.AddCert(cert)
		found++
	}
	if found == 0 {
		return nil, fmt.Errorf("CA file %s: no PEM certificate found", path)
	}
	return pool, nil
}

// ClientWithRoots is Client with its TLS root pool replaced by pool (see LoadCAPool). Verification
// stays on: there is deliberately no way to build a client here that skips it.
func ClientWithRoots(pool *x509.CertPool) (*http.Client, error) {
	if pool == nil {
		return nil, errors.New("httpsafe: nil CA pool")
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("httpsafe: http.DefaultTransport is not an *http.Transport")
	}
	transport := base.Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	c := Client()
	c.Transport = CappedTransport{Base: transport}
	return c, nil
}
