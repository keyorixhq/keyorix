// wire_transport_certificate_sources_test.go -- guard for #5219: the
// transport-certificate control must read every certificate source the listener
// wiring serves. A source registered in servercert.ListenerCertificate but still
// answered "not served yet" here was the defect for acme; this table fails the
// next source that repeats it.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/servercert"
)

// certSourceValues is every string constant CertSource* declared in
// internal/config, read from the source so a new source cannot be forgotten.
func certSourceValues(t *testing.T) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join("..", "internal", "config", "config_certificates.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, name := range vs.Names {
			if !strings.HasPrefix(name.Name, "CertSource") || i >= len(vs.Values) {
				continue
			}
			if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				v, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, v)
			}
		}
		return true
	})
	if len(out) == 0 {
		t.Fatal("no CertSource* constant found in internal/config: the guard reads nothing")
	}
	return out
}

// servedPair writes a self-signed certificate (covering name) and its key as PEM
// files and returns the paths with the DER certificate.
func servedPair(t *testing.T, name string) (certFile, keyFile string, der []byte, key *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(60 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile, der, key
}

func TestTransportCertificateControl_ReadsEverySourceTheListenersServe(t *testing.T) {
	sources := []string{"", config.CertSourcePrivateCA, config.CertSourceBYO, config.CertSourceACME, config.CertSourceProxy}
	for _, declared := range certSourceValues(t) {
		if !slices.Contains(sources, declared) {
			t.Fatalf("server.certificates.source %q is declared in internal/config but is not in this table: add it, and make the listener wiring (servercert.ListenerCertificate), this control and the CBOM read it", declared)
		}
	}

	const name = "keyorix.example.com"
	certFile, keyFile, der, key := servedPair(t, name)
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
			cfg := tlsConfig(source, name)
			cfg.Server.HTTP.TLS.CertFile, cfg.Server.HTTP.TLS.KeyFile = certFile, keyFile
			if source == config.CertSourceBYO {
				cfg.Server.Certificates.BYO = config.BYOCertConfig{CertFile: certFile, KeyFile: keyFile, CABundleFile: certFile}
			}
			if source == config.CertSourceProxy {
				cfg.Server.HTTP.TLS.Enabled = false
				cfg.Server.HTTP.TrustedProxies = []string{"10.0.0.5"}
			}

			// The listener wiring decides what is registered; this is the premise.
			_, err := servercert.ListenerCertificate(cfg, cfg.Server.HTTP, "HTTP", servercert.Events{})
			registered := err == nil && cfg.Server.HTTP.TLS.Enabled
			if source != config.CertSourceProxy && !registered {
				t.Fatalf("the listener wiring registered no certificate for source %q (%v): the guard's setup is wrong", source, err)
			}

			o := observeTransportCertificate(cfg, "v0.99.0", false, servercert.ServedLeafOf)
			switch {
			case registered:
				if o.Unobservable != "" {
					t.Fatalf("source %q is served by the listeners but the control answers %q", source, o.Unobservable)
				}
				l := onlyListener(t, o)
				if l.Certificate == nil || l.Unobservable != "" {
					t.Fatalf("source %q is served by the listeners but the control read no certificate: %+v", source, l)
				}
				if !l.Certificate.NotAfter.Equal(mustLeaf(t, der).NotAfter) {
					t.Fatalf("source %q: the control did not read the served leaf: %+v", source, l.Certificate)
				}
			default:
				// proxy: no TLS listener, nothing to read, and no certificate invented.
				if len(o.Listeners) != 0 {
					t.Fatalf("source %q serves no certificate but the control reports listeners: %+v", source, o.Listeners)
				}
			}
		})
	}
}

func mustLeaf(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
