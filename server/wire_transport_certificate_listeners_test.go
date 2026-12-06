// wire_transport_certificate_listeners_test.go -- the transport-certificate
// control reads EVERY enabled TLS listener (PR #5182 review): each listener is built
// the way the server builds it (servercert.ListenerCertificate, createHTTPTLSConfig),
// read through the real wiring step (wireTransportCertificate) and judged by the
// core's GetComplianceControls, so a healthy HTTP certificate never hides an expired gRPC one and an
// HTTP auto_cert listener is never judged by the gRPC certificate.
package main

import (
	"context"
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

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/servercert"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// writeListenerPair writes a self-signed certificate/key pair valid from
// notBefore to notAfter and returns the two paths.
func writeListenerPair(t *testing.T, cn string, notBefore, notAfter time.Time) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: notBefore, NotAfter: notAfter, DNSNames: []string{cn},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, cn+".crt"), filepath.Join(dir, cn+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func forgetServedListeners(t *testing.T) {
	t.Helper()
	servercert.RegisterServed("HTTP", nil)
	servercert.RegisterServed("gRPC", nil)
	t.Cleanup(func() {
		servercert.RegisterServed("HTTP", nil)
		servercert.RegisterServed("gRPC", nil)
	})
}

// legacyBothListeners is a legacy (no server.certificates) config with HTTP and
// gRPC both on TLS, each with its own files.
func legacyBothListeners(httpCert, httpKey, grpcCert, grpcKey string) *config.Config {
	cfg := &config.Config{}
	cfg.Server.HTTP = config.ServerInstanceConfig{Enabled: true, Host: "0.0.0.0", Port: "8080"}
	cfg.Server.HTTP.TLS = config.TLSConfig{Enabled: true, CertFile: httpCert, KeyFile: httpKey}
	cfg.Server.GRPC = config.ServerInstanceConfig{Enabled: true, Host: "0.0.0.0", Port: "9090"}
	cfg.Server.GRPC.TLS = config.TLSConfig{Enabled: true, CertFile: grpcCert, KeyFile: grpcKey}
	return cfg
}

// transportVerdict is the control's status and detail for cfg as a running
// server reports it: a core with the real wiring step installed
// (wireTransportCertificate), read through GetComplianceControls.
func transportVerdict(t *testing.T, cfg *config.Config) (core.ControlStatus, string) {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(
		&models.User{}, &models.Role{}, &models.UserRole{}, &models.Project{},
		&models.Environment{}, &models.SecretNode{}, &models.RotationPolicy{},
		&models.AuditEvent{}, &models.AnomalyAlert{}, &models.LegalHold{},
		&models.SoDPolicy{}, &models.AccessReviewCampaign{}, &models.AccessReviewItem{},
		&models.BreakGlassActivation{}, &models.AccessRequest{}, &models.RiskException{},
	))
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	require.NoError(t, wireTransportCertificate(&coreWiring{cfg: cfg, core: c}))
	got, err := c.GetComplianceControls(context.Background())
	require.NoError(t, err)
	for _, ctrl := range got.Controls {
		if ctrl.ID == "transport-certificate" {
			return ctrl.Status, ctrl.Detail
		}
	}
	t.Fatal("no transport-certificate control")
	return "", ""
}

// Legacy source, both listeners on TLS: HTTP serves a 90-day certificate, gRPC an
// expired one. Before the fix only HTTP was read and the control said pass.
func TestTransportCertificate_HTTPHealthyGRPCExpiredIsGap(t *testing.T) {
	forgetServedListeners(t)
	now := time.Now()
	httpCert, httpKey := writeListenerPair(t, "http.example", now.Add(-time.Hour), now.Add(90*24*time.Hour))
	grpcCert, grpcKey := writeListenerPair(t, "grpc.example", now.Add(-48*time.Hour), now.Add(-time.Hour))
	cfg := legacyBothListeners(httpCert, httpKey, grpcCert, grpcKey)

	if _, err := createHTTPTLSConfig(cfg, servercert.Events{}); err != nil {
		t.Fatal(err)
	}
	// What server/grpc's createGRPCTLSConfigWithEvents builds the gRPC listener from.
	if _, err := servercert.ListenerCertificate(cfg, cfg.Server.GRPC, "gRPC", servercert.Events{}); err != nil {
		t.Fatal(err)
	}

	status, detail := transportVerdict(t, cfg)
	if status != core.ControlStatusGap {
		t.Fatalf("status %q (%s), want gap: the gRPC listener serves an expired certificate", status, detail)
	}
	if !strings.Contains(detail, "the gRPC listener: the server certificate expired") {
		t.Fatalf("detail %q must name the gRPC listener and its expiry", detail)
	}

	// The same two listeners, both healthy, pass and name both.
	grpcCert, grpcKey = writeListenerPair(t, "grpc.example", now.Add(-time.Hour), now.Add(60*24*time.Hour))
	cfg.Server.GRPC.TLS.CertFile, cfg.Server.GRPC.TLS.KeyFile = grpcCert, grpcKey
	if _, err := servercert.ListenerCertificate(cfg, cfg.Server.GRPC, "gRPC", servercert.Events{}); err != nil {
		t.Fatal(err)
	}
	status, detail = transportVerdict(t, cfg)
	if status != core.ControlStatusPass || !strings.Contains(detail, "the HTTP listener") || !strings.Contains(detail, "the gRPC listener") {
		t.Fatalf("status %q detail %q, want pass naming both listeners", status, detail)
	}
}

// HTTP on legacy auto_cert, gRPC on a certificate file: createHTTPTLSConfig returns
// before any certificate is registered for HTTP, so HTTP has nothing readable.
// Before the fix the gRPC leaf was read in its place and the control said pass; the
// HTTP listener must make it Unknown, never Pass.
func TestTransportCertificate_HTTPAutoCertGRPCFileIsUnknown(t *testing.T) {
	forgetServedListeners(t)
	now := time.Now()
	grpcCert, grpcKey := writeListenerPair(t, "grpc.example", now.Add(-time.Hour), now.Add(90*24*time.Hour))
	cfg := legacyBothListeners(grpcCert, grpcKey, grpcCert, grpcKey)
	// HTTP first served the gRPC pair from a file; a rebuild on auto_cert must
	// forget that hook rather than keep reporting the old certificate.
	if _, err := createHTTPTLSConfig(cfg, servercert.Events{}); err != nil {
		t.Fatal(err)
	}
	cfg.Server.HTTP.TLS = config.TLSConfig{Enabled: true, AutoCert: true}

	httpTLS, err := createHTTPTLSConfig(cfg, servercert.Events{})
	if err != nil || httpTLS != nil {
		t.Fatalf("createHTTPTLSConfig = %v, %v: want the auto_cert path (nil, nil)", httpTLS, err)
	}
	if _, err := servercert.ListenerCertificate(cfg, cfg.Server.GRPC, "gRPC", servercert.Events{}); err != nil {
		t.Fatal(err)
	}

	status, detail := transportVerdict(t, cfg)
	if status != core.ControlStatusUnknown {
		t.Fatalf("status %q (%s), want unknown: the HTTP listener's auto_cert certificate is not observable", status, detail)
	}
	if !strings.Contains(detail, "the HTTP listener") || !strings.Contains(detail, "auto_cert") {
		t.Fatalf("detail %q must say the HTTP listener (auto_cert) was not observed", detail)
	}
}
