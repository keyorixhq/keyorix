package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
)

// writeSANPair writes a self-signed ECDSA server certificate for localhost
// (SAN, serverAuth) and its key; the certificate doubles as its own CA bundle.
func writeSANPair(t *testing.T, dir string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "byo test"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, "byo.crt"), filepath.Join(dir, "byo.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func byoHTTPConfig(certFile, keyFile string, names ...string) *config.Config {
	cfg := &config.Config{}
	cfg.Server.HTTP.Enabled = true
	cfg.Server.HTTP.TLS = config.TLSConfig{Enabled: true}
	cfg.Server.Certificates = config.CertificatesConfig{
		Source: config.CertSourceBYO,
		Names:  names,
		BYO:    config.BYOCertConfig{CertFile: certFile, KeyFile: keyFile, CABundleFile: certFile},
	}
	return cfg
}

// TestCreateTLSConfig_BYO_RefusesAtStart: under source byo the HTTP listener
// does not start on a pair that fails ADR-126 2.5, and says why.
func TestCreateTLSConfig_BYO_RefusesAtStart(t *testing.T) {
	cnOnlyCert, cnOnlyKey := writeSelfSignedCert(t, t.TempDir()) // CN "test", no SAN
	goodCert, goodKey := writeSANPair(t, t.TempDir())
	for _, tc := range []struct {
		name  string
		cfg   *config.Config
		inMsg string
	}{
		{"CN-only certificate", byoHTTPConfig(cnOnlyCert, cnOnlyKey, "localhost"), "only a common name"},
		{"configured name not covered", byoHTTPConfig(goodCert, goodKey, "keyorix.lab.example"), "keyorix.lab.example"},
		{"no names", byoHTTPConfig(goodCert, goodKey), "server.certificates.names"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tlsCfg, err := createTLSConfig(tc.cfg)
			if err == nil {
				t.Fatalf("createTLSConfig accepted it (config %v)", tlsCfg != nil)
			}
			if !strings.Contains(err.Error(), tc.inMsg) {
				t.Fatalf("refusal %q does not mention %q", err, tc.inMsg)
			}
		})
	}
	t.Run("auto_cert with byo", func(t *testing.T) {
		cfg := byoHTTPConfig(goodCert, goodKey, "localhost")
		cfg.Server.HTTP.TLS.AutoCert = true
		if _, err := createTLSConfig(cfg); err == nil || !strings.Contains(err.Error(), "auto_cert") {
			t.Fatalf("got %v, want a refusal naming auto_cert", err)
		}
	})
}

// TestCreateTLSConfig_BYO_ServesPairWithPQKeyExchange: a valid byo pair is
// served, the listener does not set CurvePreferences (INV-GRPC-pq-key-exchange
// extended to the byo source, ADR-126 2.10), and a Go client negotiates the
// hybrid post-quantum group with it.
func TestCreateTLSConfig_BYO_ServesPairWithPQKeyExchange(t *testing.T) {
	certFile, keyFile := writeSANPair(t, t.TempDir())
	for _, mode := range []string{"", config.TLSModeStrict} {
		cfg := byoHTTPConfig(certFile, keyFile, "localhost")
		cfg.Server.HTTP.TLSMode = mode
		srvCfg, err := createTLSConfig(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if srvCfg.CurvePreferences != nil {
			t.Fatalf("mode %q: CurvePreferences = %v, want nil", mode, srvCfg.CurvePreferences)
		}
		pemBytes, err := os.ReadFile(certFile)
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pemBytes)
		state := pipeHandshake(t, srvCfg, &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12})
		if !fips140.Enabled() && state.CurveID != tls.X25519MLKEM768 {
			t.Fatalf("mode %q: negotiated group %v, want X25519MLKEM768", mode, state.CurveID)
		}
	}
}

func pipeHandshake(t *testing.T, srvCfg, cliCfg *tls.Config) tls.ConnectionState {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close() //nolint:errcheck
	defer b.Close() //nolint:errcheck
	srv := tls.Server(a, srvCfg)
	errc := make(chan error, 1)
	go func() { errc <- srv.Handshake() }()
	cli := tls.Client(b, cliCfg)
	if err := cli.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-errc; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	return cli.ConnectionState()
}
