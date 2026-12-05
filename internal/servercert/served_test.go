package servercert

import (
	"crypto/tls"
	"errors"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

func forgetServed(t *testing.T) {
	t.Helper()
	RegisterServed("HTTP", nil)
	RegisterServed("gRPC", nil)
	t.Cleanup(func() {
		RegisterServed("HTTP", nil)
		RegisterServed("gRPC", nil)
	})
}

// ServedLeaf reads the leaf through the same GetCertificate the listener hands to
// TLS, for every source ListenerCertificate builds, and returns the public
// certificate only.
func TestServedLeaf_EachSource(t *testing.T) {
	root := newTestCA(t, "Org Root", nil)
	dir := t.TempDir()
	bder, bkey := issue(t, root, leafSpec{dns: []string{"keyorix.lab.example"}})
	byoCert, byoKey := writePair(t, dir, bkey, bder)
	bundle := writeBundle(t, dir, root)
	lder, lkey := issue(t, root, leafSpec{cn: "legacy.example"})
	legacyCert, legacyKey := writePair(t, t.TempDir(), lkey, lder)

	t.Run("nothing registered", func(t *testing.T) {
		forgetServed(t)
		if _, err := ServedLeaf(); !errors.Is(err, ErrNoServedCertificate) {
			t.Fatalf("err = %v, want ErrNoServedCertificate", err)
		}
	})

	t.Run("legacy listener files", func(t *testing.T) {
		forgetServed(t)
		cfg := listenerConfig(legacyCert, legacyKey)
		if _, err := ListenerCertificate(cfg, cfg.Server.HTTP, "HTTP", Events{}); err != nil {
			t.Fatal(err)
		}
		leaf, err := ServedLeaf()
		if err != nil {
			t.Fatal(err)
		}
		if leaf.Subject.CommonName != "legacy.example" {
			t.Fatalf("leaf CN %q, want the legacy pair", leaf.Subject.CommonName)
		}
	})

	t.Run("byo pair, not the listener files", func(t *testing.T) {
		forgetServed(t)
		cfg := listenerConfig(legacyCert, legacyKey)
		cfg.Server.Certificates = config.CertificatesConfig{
			Source: config.CertSourceBYO, Names: []string{"keyorix.lab.example"},
			BYO: config.BYOCertConfig{CertFile: byoCert, KeyFile: byoKey, CABundleFile: bundle},
		}
		if _, err := ListenerCertificate(cfg, cfg.Server.HTTP, "HTTP", Events{}); err != nil {
			t.Fatal(err)
		}
		leaf, err := ServedLeaf()
		if err != nil {
			t.Fatal(err)
		}
		if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "keyorix.lab.example" {
			t.Fatalf("leaf SANs %v, want the byo pair's", leaf.DNSNames)
		}
	})

	t.Run("private-ca: the registered source, held in memory", func(t *testing.T) {
		forgetServed(t)
		t.Cleanup(func() { UsePrivateCA(nil) })
		der, key := issue(t, root, leafSpec{dns: []string{"keyorix.lab.example"}})
		UsePrivateCA(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return tlsCert(t, key, der), nil })
		cfg := listenerConfig("", "")
		cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourcePrivateCA, Names: []string{"keyorix.lab.example"}}
		if _, err := ListenerCertificate(cfg, cfg.Server.HTTP, "HTTP", Events{}); err != nil {
			t.Fatal(err)
		}
		leaf, err := ServedLeaf()
		if err != nil {
			t.Fatal(err)
		}
		if leaf.DNSNames[0] != "keyorix.lab.example" {
			t.Fatalf("leaf SANs %v", leaf.DNSNames)
		}
	})

	t.Run("gRPC is read when HTTP serves none", func(t *testing.T) {
		forgetServed(t)
		cfg := listenerConfig(legacyCert, legacyKey)
		if _, err := ListenerCertificate(cfg, cfg.Server.HTTP, "gRPC", Events{}); err != nil {
			t.Fatal(err)
		}
		if _, err := ServedLeaf(); err != nil {
			t.Fatalf("gRPC listener's leaf not read: %v", err)
		}
	})

	t.Run("a listener that failed to build registers nothing", func(t *testing.T) {
		forgetServed(t)
		cfg := listenerConfig(legacyCert, legacyKey)
		cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourcePrivateCA}
		UsePrivateCA(nil)
		if _, err := ListenerCertificate(cfg, cfg.Server.HTTP, "HTTP", Events{}); err == nil {
			t.Fatal("expected the private-ca listener to refuse without a source")
		}
		if _, err := ServedLeaf(); !errors.Is(err, ErrNoServedCertificate) {
			t.Fatalf("err = %v, want ErrNoServedCertificate", err)
		}
	})

	t.Run("a source that returns no certificate is an error, never a guess", func(t *testing.T) {
		forgetServed(t)
		RegisterServed("HTTP", func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, errors.New("boom") })
		if _, err := ServedLeaf(); err == nil || errors.Is(err, ErrNoServedCertificate) {
			t.Fatalf("err = %v, want the source's error", err)
		}
		RegisterServed("HTTP", func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &tls.Certificate{}, nil })
		if _, err := ServedLeaf(); err == nil {
			t.Fatal("an empty chain must be an error")
		}
	})
}
