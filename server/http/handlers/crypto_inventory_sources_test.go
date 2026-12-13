package handlers

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/cryptoinventory"
	"github.com/keyorixhq/keyorix/internal/servercert"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// Guard for #5219 (the CBOM side of the transport-certificate control's guard in
// server/wire_transport_certificate_sources_test.go): every source the listener
// wiring serves (servercert.ListenerCertificate builds a hook for it) must be
// inventoried from that hook, never answered with "not served yet" or left to the
// listeners' ignored cert_file. The next source added fails this table until the
// inventory reads it.
func TestCryptoInventory_ReadsEverySourceTheListenersServe(t *testing.T) {
	sources := []string{"", config.CertSourcePrivateCA, config.CertSourceBYO, config.CertSourceACME, config.CertSourceProxy}
	for _, declared := range certSourceConstants(t) {
		if !slices.Contains(sources, declared) {
			t.Fatalf("server.certificates.source %q is declared in internal/config but is not in this table: add it, and make the listener wiring (servercert.ListenerCertificate), the transport-certificate control and the CBOM read it", declared)
		}
	}

	const name = "keyorix.example.com"
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(60 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	require.NoError(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600))

	hook := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
	}
	servercert.UsePrivateCA(hook)
	// As serveACME registers the ACME source: its hook, and its read-only leaf
	// reader, which is what the reports read under acme.
	servercert.UseACME(hook)
	servercert.UseACMELeaf(func() (*x509.Certificate, error) { return x509.ParseCertificate(der) })
	t.Cleanup(func() {
		servercert.UsePrivateCA(nil)
		servercert.UseACME(nil)
		servercert.UseACMELeaf(nil)
		servercert.RegisterServed("HTTP", nil)
		servercert.RegisterServed("gRPC", nil)
	})

	for _, source := range sources {
		t.Run("source="+source, func(t *testing.T) {
			servercert.RegisterServed("HTTP", nil)
			f := newCryptoInvFixture(t)
			f.cfg.Server.HTTP.TLS.CertFile, f.cfg.Server.HTTP.TLS.KeyFile = certFile, keyFile
			f.cfg.Server.Certificates = config.CertificatesConfig{Source: source, Names: []string{name}}
			if source == config.CertSourceBYO {
				f.cfg.Server.Certificates.BYO = config.BYOCertConfig{CertFile: certFile, KeyFile: keyFile, CABundleFile: certFile}
			}
			if source == config.CertSourceProxy {
				f.cfg.Server.HTTP.TLS.Enabled = false
				f.cfg.Server.HTTP.TrustedProxies = []string{"10.0.0.5"}
			}

			// The listener wiring decides what is registered; this is the premise.
			_, err := servercert.ListenerCertificate(f.cfg, f.cfg.Server.HTTP, "HTTP", servercert.Events{})
			registered := err == nil && f.cfg.Server.HTTP.TLS.Enabled
			if source != config.CertSourceProxy {
				require.True(t, registered, "the listener wiring registered no certificate for source %q (%v): the guard's setup is wrong", source, err)
			}

			w := f.get(t, "", true)
			require.Equal(t, http.StatusOK, w.Code)
			var env struct {
				Data cryptoinventory.Inventory `json:"data"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env))
			assets := map[string]cryptoinventory.Asset{}
			for _, a := range env.Data.Assets {
				assets[a.ID] = a
			}
			body := w.Body.String()
			require.NotContains(t, strings.ToLower(body), "not served", "source %q is answered as not served", source)
			require.NotContains(t, strings.ToLower(body), "serve yet", "source %q is answered as not served yet", source)

			switch source {
			case "":
				require.Contains(t, assets, "tls.http", "legacy keeps the listener's own cert_file entry")
				require.NotContains(t, assets, "tls.transport.http")
			case config.CertSourceProxy:
				require.NotContains(t, assets, "tls.transport.http", "proxy holds no certificate")
				require.NotContains(t, assets, "tls.http")
			default:
				require.True(t, registered)
				a, ok := assets["tls.transport.http"]
				require.True(t, ok, "source %q is served by the listeners but the CBOM lists no certificate for it", source)
				require.Equal(t, "ECDSA-P256", a.Algorithm, "source %q: the CBOM did not read the served leaf", source)
				require.NotContains(t, assets, "tls.http", "source %q ignores the listener's cert_file", source)
				require.NotContains(t, body, certFile+"\"", "source %q: the listener's cert_file must not be listed", source)
			}
		})
	}
}

// certSourceConstants is every string constant CertSource* declared in
// internal/config, read from the source so a new source cannot be forgotten.
func certSourceConstants(t *testing.T) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(srcpath.RepoRoot(), "internal/config/config_certificates.go"), nil, 0)
	require.NoError(t, err)
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, id := range vs.Names {
			if !strings.HasPrefix(id.Name, "CertSource") || i >= len(vs.Values) {
				continue
			}
			if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				v, err := strconv.Unquote(lit.Value)
				require.NoError(t, err)
				out = append(out, v)
			}
		}
		return true
	})
	require.NotEmpty(t, out, "no CertSource* constant found in internal/config: the guard reads nothing")
	return out
}
