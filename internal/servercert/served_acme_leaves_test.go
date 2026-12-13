package servercert

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestServedLeaves_ACMEPerName: under source acme ServedLeavesOf returns what
// the per-name reader (UseACMELeaves) returns, one entry per name, never calling
// GetCertificate. Without that reader it falls back to the single leaf with no
// name; clearing the source or rebuilding the listener drops the reader.
func TestServedLeaves_ACMEPerName(t *testing.T) {
	forgetServed(t)
	t.Cleanup(func() { UseACME(nil); UseACMELeaf(nil); UseACMELeaves(nil) })
	root := newTestCA(t, "ACME CA", nil)
	der, _ := issue(t, root, leafSpec{dns: []string{"demo.keyorix.com"}})
	one, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	cfg := listenerConfig("", "")
	cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourceACME, Names: []string{"demo.keyorix.com", "api.keyorix.com"}}

	getCalls := 0
	UseACME(func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		getCalls++
		return nil, errors.New("acme/autocert: missing server name")
	})
	missing := &UnobservableError{Reason: "none yet"}
	UseACMELeaf(func() (*x509.Certificate, error) { return one, nil })
	UseACMELeaves(func() []ServedLeaf {
		return []ServedLeaf{{Name: "demo.keyorix.com", Leaf: one}, {Name: "api.keyorix.com", Err: missing}}
	})
	if _, err := ListenerCertificate(cfg, cfg.Server.HTTP, "HTTP", Events{}); err != nil {
		t.Fatal(err)
	}

	got, err := ServedLeavesOf("HTTP")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "demo.keyorix.com" || got[0].Leaf != one || got[1].Name != "api.keyorix.com" || !errors.Is(got[1].Err, missing) {
		t.Fatalf("per-name reader not used: %+v", got)
	}

	// No per-name reader registered: the single leaf, unnamed.
	UseACMELeaves(nil)
	got, err = ServedLeavesOf("HTTP")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "" || got[0].Leaf != one {
		t.Fatalf("fallback: %+v", got)
	}

	// A rebuilt listener keeps no per-name reader, and a listener never built
	// serves none this server can read.
	UseACMELeaves(func() []ServedLeaf { return []ServedLeaf{{Name: "x", Leaf: one}} })
	RegisterServed("HTTP", func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, errors.New("other") })
	if _, err := ServedLeavesOf("HTTP"); err == nil {
		t.Fatal("a rebuilt listener kept the per-name reader")
	}
	if _, err := ServedLeavesOf("gRPC"); !errors.Is(err, ErrNoServedCertificate) {
		t.Fatalf("gRPC never built: %v", err)
	}
	if getCalls != 0 {
		t.Fatalf("GetCertificate was called %d times", getCalls)
	}
}
