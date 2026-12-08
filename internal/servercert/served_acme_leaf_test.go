package servercert

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestServedLeaf_ACMEReadsTheLeafReader: under source acme ServedLeafOf reads
// the reader registered with UseACMELeaf and never calls the listener's
// GetCertificate (which needs a client's name and may order a certificate).
// Without a reader it is ErrNoServedCertificate; the reader's state
// (UnobservableError) passes through as is; clearing the source clears its
// reader; a listener rebuilt under another source, or one that failed to
// build, keeps no reader.
func TestServedLeaf_ACMEReadsTheLeafReader(t *testing.T) {
	forgetServed(t)
	t.Cleanup(func() { UseACME(nil); UseACMELeaf(nil) })
	root := newTestCA(t, "ACME CA", nil)
	der, _ := issue(t, root, leafSpec{dns: []string{"demo.keyorix.com"}})
	want, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	cfg := listenerConfig("", "")
	cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourceACME, Names: []string{"demo.keyorix.com"}}

	getCalls := 0
	UseACME(func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		getCalls++
		return nil, errors.New("acme/autocert: missing server name")
	})
	UseACMELeaf(nil)
	for _, l := range []struct {
		name string
		inst config.ServerInstanceConfig
	}{{"HTTP", cfg.Server.HTTP}, {"gRPC", cfg.Server.GRPC}} {
		if _, err := ListenerCertificate(cfg, l.inst, l.name, Events{}); err != nil {
			t.Fatalf("%s: %v", l.name, err)
		}
	}

	if _, err := ServedLeafOf("HTTP"); !errors.Is(err, ErrNoServedCertificate) {
		t.Fatalf("no leaf reader: err = %v, want ErrNoServedCertificate", err)
	}

	state := &UnobservableError{Reason: "no ACME certificate for demo.keyorix.com has been obtained yet"}
	UseACMELeaf(func() (*x509.Certificate, error) { return nil, state })
	var u *UnobservableError
	if _, err := ServedLeafOf("gRPC"); !errors.As(err, &u) || u != state {
		t.Fatalf("reader state: err = %v, want the reader's UnobservableError as is", err)
	}

	UseACMELeaf(func() (*x509.Certificate, error) { return nil, nil })
	if leaf, err := ServedLeafOf("HTTP"); leaf != nil || err == nil {
		t.Fatalf("reader returned nothing: leaf %v err %v, want an error", leaf, err)
	}

	UseACMELeaf(func() (*x509.Certificate, error) { return want, nil })
	for _, l := range []string{"HTTP", "gRPC"} {
		got, err := ServedLeafOf(l)
		if err != nil || got != want {
			t.Fatalf("%s: leaf %v err %v, want the reader's leaf", l, got, err)
		}
	}
	if getCalls != 0 {
		t.Fatalf("ServedLeafOf called the ACME GetCertificate %d times", getCalls)
	}

	// Clearing the source clears its reader: nothing left to report.
	UseACME(nil)
	if _, err := ServedLeafOf("HTTP"); !errors.Is(err, ErrNoServedCertificate) {
		t.Fatalf("after UseACME(nil): err = %v, want ErrNoServedCertificate", err)
	}
	UseACMELeaf(func() (*x509.Certificate, error) { return want, nil })

	// A failed rebuild registers nothing and forgets the reader.
	cfg.Server.HTTP.TLS.AutoCert = true
	if _, err := ListenerCertificate(cfg, cfg.Server.HTTP, "HTTP", Events{}); err == nil {
		t.Fatal("auto_cert with source acme must be refused")
	}
	if _, err := ServedLeafOf("HTTP"); !errors.Is(err, ErrNoServedCertificate) {
		t.Fatalf("after a failed rebuild: err = %v, want ErrNoServedCertificate", err)
	}

	// A reader is never kept for a listener without a hook.
	RegisterServed("gRPC", nil)
	RegisterServedLeaf("gRPC", func() (*x509.Certificate, error) { return want, nil })
	if _, err := ServedLeafOf("gRPC"); !errors.Is(err, ErrNoServedCertificate) {
		t.Fatalf("reader without a hook: err = %v, want ErrNoServedCertificate", err)
	}
}
