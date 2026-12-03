package servercert

import (
	"crypto/tls"
	"crypto/x509"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

// listenerConfig is a config with an HTTP TLS listener whose legacy files are
// legacyCert/legacyKey.
func listenerConfig(legacyCert, legacyKey string) *config.Config {
	cfg := &config.Config{}
	cfg.Server.HTTP.Enabled = true
	cfg.Server.HTTP.TLS.Enabled = true
	cfg.Server.HTTP.TLS.CertFile, cfg.Server.HTTP.TLS.KeyFile = legacyCert, legacyKey
	return cfg
}

// TestListenerCertificate_SourceSelection: legacy (no block) serves the
// listener's own files unvalidated, exactly as before; byo serves the byo pair
// through the validator, even when the listener names other files; byo with
// auto_cert on the listener is refused.
func TestListenerCertificate_SourceSelection(t *testing.T) {
	root := newTestCA(t, "Org Root", nil)
	legacyDir, byoDir := t.TempDir(), t.TempDir()

	// The legacy pair would fail byo validation (CN only): it must still be
	// served when the block is absent, so legacy behaviour is unchanged.
	lder, lkey := issue(t, root, leafSpec{cn: "legacy.example"})
	legacyCert, legacyKey := writePair(t, legacyDir, lkey, lder)
	bder, bkey := issue(t, root, leafSpec{dns: []string{"keyorix.lab.example"}})
	byoCert, byoKey := writePair(t, byoDir, bkey, bder)
	bundle := writeBundle(t, byoDir, root)

	served := func(t *testing.T, cfg *config.Config) string {
		t.Helper()
		get, err := ListenerCertificate(cfg, cfg.Server.HTTP, "HTTP", Events{})
		if err != nil {
			t.Fatal(err)
		}
		c, err := get(nil)
		if err != nil {
			t.Fatal(err)
		}
		l, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return l.Subject.CommonName + "|" + strings.Join(l.DNSNames, ",")
	}

	t.Run("legacy serves the listener files", func(t *testing.T) {
		if got := served(t, listenerConfig(legacyCert, legacyKey)); got != "legacy.example|" {
			t.Fatalf("served %q, want the legacy CN-only pair", got)
		}
	})

	byo := func(cfg *config.Config) *config.Config {
		cfg.Server.Certificates = config.CertificatesConfig{
			Source: config.CertSourceBYO, Names: []string{"keyorix.lab.example"},
			BYO: config.BYOCertConfig{CertFile: byoCert, KeyFile: byoKey, CABundleFile: bundle},
		}
		return cfg
	}
	t.Run("byo serves the byo pair, not the listener files", func(t *testing.T) {
		if got := served(t, byo(listenerConfig(legacyCert, legacyKey))); got != "|keyorix.lab.example" {
			t.Fatalf("served %q, want the byo pair", got)
		}
	})
	t.Run("byo with auto_cert on the listener is refused", func(t *testing.T) {
		cfg := byo(listenerConfig("", ""))
		cfg.Server.HTTP.TLS.AutoCert = true
		_, err := ListenerCertificate(cfg, cfg.Server.HTTP, "HTTP", Events{})
		if err == nil || !strings.Contains(err.Error(), "auto_cert") {
			t.Fatalf("got %v, want a refusal naming auto_cert", err)
		}
	})
	t.Run("byo pair that fails validation refuses the listener", func(t *testing.T) {
		cfg := byo(listenerConfig("", ""))
		cfg.Server.Certificates.BYO.CertFile, cfg.Server.Certificates.BYO.KeyFile = legacyCert, legacyKey
		_, err := ListenerCertificate(cfg, cfg.Server.HTTP, "HTTP", Events{})
		if ReasonOf(err) != ReasonNoSAN {
			t.Fatalf("got %v, want a %s refusal", err, ReasonNoSAN)
		}
	})
}

// TestListenerCertificate_PrivateCA: under source private-ca the listener
// serves the registered private-CA source and never its own files; with none
// registered, or with auto_cert, it refuses.
func TestListenerCertificate_PrivateCA(t *testing.T) {
	root := newTestCA(t, "Org Root", nil)
	der, key := issue(t, root, leafSpec{dns: []string{"legacy.example"}})
	certFile, keyFile := writePair(t, t.TempDir(), key, der)
	cfg := listenerConfig(certFile, keyFile)
	cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourcePrivateCA, Names: []string{"keyorix.lab.example"}}
	t.Cleanup(func() { UsePrivateCA(nil) })

	UsePrivateCA(nil)
	if _, err := ListenerCertificate(cfg, cfg.Server.HTTP, "HTTP", Events{}); err == nil || !strings.Contains(err.Error(), "private CA is not open") {
		t.Fatalf("no source registered: err = %v, want a refusal (never the listener files)", err)
	}

	want := &tls.Certificate{Certificate: [][]byte{[]byte("from-the-private-ca")}}
	UsePrivateCA(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return want, nil })
	get, err := ListenerCertificate(cfg, cfg.Server.HTTP, "HTTP", Events{})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := get(nil); got != want {
		t.Fatal("the listener does not serve the registered private-CA source")
	}

	cfg.Server.HTTP.TLS.AutoCert = true
	if _, err := ListenerCertificate(cfg, cfg.Server.HTTP, "HTTP", Events{}); err == nil || !strings.Contains(err.Error(), "auto_cert") {
		t.Fatalf("auto_cert with private-ca: err = %v", err)
	}
}
