package servercert

import (
	"crypto/tls"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestListenerCertificate_ACME: under source acme both listeners serve the
// registered ACME source (one identity, ADR-126 2.6) and never their own
// files; with none registered, or with the listener's legacy auto_cert, the
// listener refuses. gRPC gets the same source: "ACME on gRPC stays refused
// unless the same source feeds both listeners", and here it does.
func TestListenerCertificate_ACME(t *testing.T) {
	root := newTestCA(t, "Org Root", nil)
	der, key := issue(t, root, leafSpec{dns: []string{"legacy.example"}})
	certFile, keyFile := writePair(t, t.TempDir(), key, der)
	cfg := listenerConfig(certFile, keyFile)
	cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourceACME, Names: []string{"demo.keyorix.com"}}
	t.Cleanup(func() { UseACME(nil) })

	UseACME(nil)
	if _, err := ListenerCertificate(cfg, cfg.Server.HTTP, "HTTP", Events{}); err == nil || !strings.Contains(err.Error(), "ACME source is not running") {
		t.Fatalf("no source registered: err = %v, want a refusal (never the listener files)", err)
	}

	want := &tls.Certificate{Certificate: [][]byte{[]byte("from-acme")}}
	UseACME(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return want, nil })
	for _, l := range []struct {
		name string
		inst config.ServerInstanceConfig
	}{{"HTTP", cfg.Server.HTTP}, {"gRPC", cfg.Server.GRPC}} {
		get, err := ListenerCertificate(cfg, l.inst, l.name, Events{})
		if err != nil {
			t.Fatalf("%s: %v", l.name, err)
		}
		if got, _ := get(nil); got != want {
			t.Fatalf("the %s listener does not serve the registered ACME source", l.name)
		}
	}

	cfg.Server.HTTP.TLS.AutoCert = true
	if _, err := ListenerCertificate(cfg, cfg.Server.HTTP, "HTTP", Events{}); err == nil || !strings.Contains(err.Error(), "auto_cert") {
		t.Fatalf("auto_cert with source acme: err = %v", err)
	}
}
