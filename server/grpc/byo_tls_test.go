package grpc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestCreateGRPCTLSConfig_BYO: under source byo the gRPC listener serves the
// byo pair only after ADR-126 2.5 passes (a CN-only pair refuses the start),
// and a valid pair leaves CurvePreferences unset (INV-GRPC-pq-key-exchange).
func TestCreateGRPCTLSConfig_BYO(t *testing.T) {
	dir := t.TempDir()
	cnOnlyCert, cnOnlyKey := filepath.Join(dir, "cn.crt"), filepath.Join(dir, "cn.key")
	writeECDSAPairGRPC(t, cnOnlyCert, cnOnlyKey, 1) // CN "localhost", no SAN
	sanCert, sanKey := writeSANPairGRPC(t, t.TempDir())

	byo := func(certFile, keyFile string) *config.Config {
		cfg := &config.Config{}
		cfg.Server.GRPC.TLS = config.TLSConfig{Enabled: true}
		cfg.Server.Certificates = config.CertificatesConfig{
			Source: config.CertSourceBYO, Names: []string{"localhost"},
			BYO: config.BYOCertConfig{CertFile: certFile, KeyFile: keyFile, CABundleFile: certFile},
		}
		return cfg
	}
	if _, err := createGRPCTLSConfig(byo(cnOnlyCert, cnOnlyKey)); err == nil || !strings.Contains(err.Error(), "only a common name") {
		t.Fatalf("CN-only byo pair: got %v, want a start refusal saying it has only a common name", err)
	}
	for _, mode := range []string{"", config.TLSModeStrict} {
		cfg := byo(sanCert, sanKey)
		cfg.Server.GRPC.TLSMode = mode
		tc, err := createGRPCTLSConfig(cfg)
		if err != nil {
			t.Fatalf("mode %q: valid byo pair refused: %v", mode, err)
		}
		if tc.CurvePreferences != nil {
			t.Fatalf("mode %q: CurvePreferences = %v, want nil", mode, tc.CurvePreferences)
		}
		c, err := tc.GetCertificate(nil)
		if err != nil || c == nil {
			t.Fatalf("mode %q: GetCertificate = %v, %v", mode, c, err)
		}
	}
}

func writeSANPairGRPC(t *testing.T, dir string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"localhost"},
		Subject:      pkix.Name{CommonName: "byo test"},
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
