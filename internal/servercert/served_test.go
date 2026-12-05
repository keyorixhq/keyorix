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

// ServedLeafOf reads the leaf through the same GetCertificate the listener hands to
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
		if _, err := ServedLeafOf("HTTP"); !errors.Is(err, ErrNoServedCertificate) {
			t.Fatalf("err = %v, want ErrNoServedCertificate", err)
		}
	})

	t.Run("legacy listener files", func(t *testing.T) {
		forgetServed(t)
		cfg := listenerConfig(legacyCert, legacyKey)
		if _, err := ListenerCertificate(cfg, cfg.Server.HTTP, "HTTP", Events{}); err != nil {
			t.Fatal(err)
		}
		leaf, err := ServedLeafOf("HTTP")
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
		leaf, err := ServedLeafOf("HTTP")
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
		leaf, err := ServedLeafOf("HTTP")
		if err != nil {
			t.Fatal(err)
		}
		if leaf.DNSNames[0] != "keyorix.lab.example" {
			t.Fatalf("leaf SANs %v", leaf.DNSNames)
		}
	})

	t.Run("each listener is read on its own: legacy files differ per listener", func(t *testing.T) {
		forgetServed(t)
		gder, gkey := issue(t, root, leafSpec{cn: "grpc.example"})
		grpcCert, grpcKey := writePair(t, t.TempDir(), gkey, gder)
		cfg := listenerConfig(legacyCert, legacyKey)
		cfg.Server.GRPC.Enabled, cfg.Server.GRPC.TLS.Enabled = true, true
		cfg.Server.GRPC.TLS.CertFile, cfg.Server.GRPC.TLS.KeyFile = grpcCert, grpcKey
		if _, err := ListenerCertificate(cfg, cfg.Server.HTTP, "HTTP", Events{}); err != nil {
			t.Fatal(err)
		}
		if _, err := ListenerCertificate(cfg, cfg.Server.GRPC, "gRPC", Events{}); err != nil {
			t.Fatal(err)
		}
		for listener, cn := range map[string]string{"HTTP": "legacy.example", "gRPC": "grpc.example"} {
			leaf, err := ServedLeafOf(listener)
			if err != nil {
				t.Fatalf("%s: %v", listener, err)
			}
			if leaf.Subject.CommonName != cn {
				t.Fatalf("%s serves CN %q, want %q", listener, leaf.Subject.CommonName, cn)
			}
		}
	})

	t.Run("only gRPC built (HTTP on auto_cert): HTTP is not read as gRPC's", func(t *testing.T) {
		forgetServed(t)
		cfg := listenerConfig(legacyCert, legacyKey)
		if _, err := ListenerCertificate(cfg, cfg.Server.HTTP, "gRPC", Events{}); err != nil {
			t.Fatal(err)
		}
		if _, err := ServedLeafOf("gRPC"); err != nil {
			t.Fatalf("gRPC listener's leaf not read: %v", err)
		}
		if _, err := ServedLeafOf("HTTP"); !errors.Is(err, ErrNoServedCertificate) {
			t.Fatalf("HTTP err = %v, want ErrNoServedCertificate", err)
		}
	})

	t.Run("a listener that failed to build registers nothing and forgets an earlier hook", func(t *testing.T) {
		forgetServed(t)
		cfg := listenerConfig(legacyCert, legacyKey)
		cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourcePrivateCA}
		UsePrivateCA(nil)
		RegisterServed("HTTP", func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &tls.Certificate{}, nil })
		if _, err := ListenerCertificate(cfg, cfg.Server.HTTP, "HTTP", Events{}); err == nil {
			t.Fatal("expected the private-ca listener to refuse without a source")
		}
		if _, err := ServedLeafOf("HTTP"); !errors.Is(err, ErrNoServedCertificate) {
			t.Fatalf("err = %v, want ErrNoServedCertificate", err)
		}
	})

	t.Run("a source that returns no certificate is an error, never a guess", func(t *testing.T) {
		forgetServed(t)
		RegisterServed("HTTP", func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, errors.New("boom") })
		if _, err := ServedLeafOf("HTTP"); err == nil || errors.Is(err, ErrNoServedCertificate) {
			t.Fatalf("err = %v, want the source's error", err)
		}
		RegisterServed("HTTP", func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &tls.Certificate{}, nil })
		if _, err := ServedLeafOf("HTTP"); err == nil {
			t.Fatal("an empty chain must be an error")
		}
	})
}

// EnabledTLSListeners is the list both readers walk: a listener that is off, or on
// without TLS, has no certificate to report.
func TestEnabledTLSListeners(t *testing.T) {
	cfg := &config.Config{}
	if got := EnabledTLSListeners(cfg); len(got) != 0 {
		t.Fatalf("nothing enabled: %v", got)
	}
	cfg.Server.HTTP.Enabled, cfg.Server.HTTP.TLS.Enabled = true, true
	cfg.Server.GRPC.TLS.Enabled = true // TLS block on, listener off
	if got := EnabledTLSListeners(cfg); len(got) != 1 || got[0] != "HTTP" {
		t.Fatalf("got %v, want [HTTP]", got)
	}
	cfg.Server.GRPC.Enabled = true
	if got := EnabledTLSListeners(cfg); len(got) != 2 || got[0] != "HTTP" || got[1] != "gRPC" {
		t.Fatalf("got %v, want [HTTP gRPC]", got)
	}
	cfg.Server.HTTP.TLS.Enabled = false
	if got := EnabledTLSListeners(cfg); len(got) != 1 || got[0] != "gRPC" {
		t.Fatalf("got %v, want [gRPC]", got)
	}
}
