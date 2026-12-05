// wire_transport_certificate_test.go -- the server's reading of its own transport
// security for the transport-certificate compliance control (ADR-126 2.12, #5080):
// each certificate source, and the cleartext upgrade grace period on both sides of
// its boundary (the release that ends it, injected like the cleartext rule's own
// tests do).
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/servercert"
)

var observerNow = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

// testLeaf is a self-made server certificate valid for `valid` from observerNow.
func testLeaf(t *testing.T, valid time.Duration, dns []string, ips []string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "keyorix"},
		NotBefore: observerNow.Add(-time.Hour), NotAfter: observerNow.Add(valid), DNSNames: dns,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, s := range ips {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP(s))
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// servedLeaf serves c on every listener.
func servedLeaf(c *x509.Certificate) func(string) (*x509.Certificate, error) {
	return func(string) (*x509.Certificate, error) { return c, nil }
}

// onlyListener is the observation's single listener reading.
func onlyListener(t *testing.T, o core.TransportCertificateObservation) core.TransportListenerCertificate {
	t.Helper()
	if len(o.Listeners) != 1 {
		t.Fatalf("observation %+v, want exactly one listener", o)
	}
	return o.Listeners[0]
}

func tlsConfig(source string, names ...string) *config.Config {
	cfg := &config.Config{}
	cfg.Server.HTTP = config.ServerInstanceConfig{Enabled: true, Host: "0.0.0.0", Port: "8080"}
	cfg.Server.HTTP.TLS.Enabled = true
	cfg.Server.Certificates = config.CertificatesConfig{Source: source, Names: names}
	return cfg
}

func TestObserveTransportCertificate_EachSource(t *testing.T) {
	good := testLeaf(t, 90*24*time.Hour, []string{"keyorix.lab.example"}, []string{"10.20.0.5"})

	t.Run("private-ca: the live leaf, names covered", func(t *testing.T) {
		o := observeTransportCertificate(tlsConfig(config.CertSourcePrivateCA, "keyorix.lab.example", "10.20.0.5"), "v0.99.0", false, servedLeaf(good))
		l := onlyListener(t, o)
		if o.Source != "private-ca" || !o.TLSEnabled || l.Listener != "HTTP" || l.Certificate == nil {
			t.Fatalf("observation %+v, want a private-ca leaf on HTTP", o)
		}
		c := l.Certificate
		if !c.NamesChecked || len(c.MissingNames) != 0 {
			t.Fatalf("names checked=%v missing=%v, want all covered", c.NamesChecked, c.MissingNames)
		}
		if c.KeyAlgorithm != "ECDSA-P256" || c.KeySizeBits != 256 || !c.NotAfter.Equal(good.NotAfter) {
			t.Fatalf("certificate %+v, want ECDSA-P256/256 with the leaf's not-after", c)
		}
	})
	t.Run("byo: a configured name the leaf does not cover is reported", func(t *testing.T) {
		o := observeTransportCertificate(tlsConfig(config.CertSourceBYO, "keyorix.lab.example", "10.99.0.1"), "v0.99.0", false, servedLeaf(good))
		if c := onlyListener(t, o).Certificate; c == nil || !reflect.DeepEqual(c.MissingNames, []string{"10.99.0.1"}) {
			t.Fatalf("observation %+v, want 10.99.0.1 missing", o)
		}
	})
	t.Run("legacy: no names declared, none checked", func(t *testing.T) {
		o := observeTransportCertificate(tlsConfig(""), "v0.99.0", false, servedLeaf(good))
		if c := onlyListener(t, o).Certificate; c == nil || c.NamesChecked || o.Source != "" {
			t.Fatalf("observation %+v, want a legacy leaf with no names judged", o)
		}
	})
	t.Run("proxy: nothing is read", func(t *testing.T) {
		cfg := tlsConfig(config.CertSourceProxy)
		cfg.Server.HTTP.TLS.Enabled = false
		cfg.Server.HTTP.TrustedProxies = []string{"10.0.0.5"}
		o := observeTransportCertificate(cfg, "v0.99.0", false, func(string) (*x509.Certificate, error) {
			t.Fatal("the proxy source has no certificate to read")
			return nil, nil
		})
		if o.Source != "proxy" || len(o.Listeners) != 0 || len(o.CleartextListeners) != 0 || o.CleartextGraceEndsRelease != "" {
			t.Fatalf("observation %+v, want proxy with no certificate and no cleartext finding", o)
		}
	})
	t.Run("acme: absent, never the legacy pair", func(t *testing.T) {
		o := observeTransportCertificate(tlsConfig(config.CertSourceACME, "keyorix.example.com"), "v0.99.0", false, func(string) (*x509.Certificate, error) {
			t.Fatal("source acme is not served by this build: no certificate must be read for it")
			return nil, nil
		})
		if len(o.Listeners) != 0 || !strings.Contains(o.Unobservable, "acme") {
			t.Fatalf("observation %+v, want an unobservable acme source", o)
		}
	})
	t.Run("legacy auto_cert: nothing readable ahead of a handshake", func(t *testing.T) {
		cfg := tlsConfig("")
		cfg.Server.HTTP.TLS.AutoCert = true
		o := observeTransportCertificate(cfg, "v0.99.0", false, func(string) (*x509.Certificate, error) { return nil, servercert.ErrNoServedCertificate })
		if l := onlyListener(t, o); l.Certificate != nil || !strings.Contains(l.Unobservable, "auto_cert") {
			t.Fatalf("observation %+v, want an auto_cert explanation", o)
		}
	})
	t.Run("a source that fails is unobservable, its own error kept out of the detail", func(t *testing.T) {
		o := observeTransportCertificate(tlsConfig(config.CertSourcePrivateCA, "keyorix.lab.example"), "v0.99.0", false, func(string) (*x509.Certificate, error) {
			return nil, errors.New("private CA: no server certificate is available at /var/lib/keyorix/ca")
		})
		l := onlyListener(t, o)
		if l.Certificate != nil || !strings.Contains(l.Unobservable, "certificate source returned an error") || strings.Contains(l.Unobservable, "/var/lib") {
			t.Fatalf("observation %+v, want the fixed phrase without the source's error text", o)
		}
	})
	t.Run("loopback-only server with TLS off", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Server.HTTP = config.ServerInstanceConfig{Enabled: true, Host: "127.0.0.1", Port: "8080"}
		o := observeTransportCertificate(cfg, "v0.99.0", false, func(string) (*x509.Certificate, error) {
			t.Fatal("no TLS listener: nothing to read")
			return nil, nil
		})
		if o.TLSEnabled || len(o.Listeners) != 0 || len(o.CleartextListeners) != 0 {
			t.Fatalf("observation %+v, want no TLS and no cleartext on the network", o)
		}
	})
}

// #5080 on both sides of the grace boundary: the real cleartext rule decides
// whether a start is softened, and the observation follows it.
func TestObserveTransportCertificate_CleartextGraceBoundary(t *testing.T) {
	never := func(string) (*x509.Certificate, error) { return nil, servercert.ErrNoServedCertificate }

	t.Run("release N, upgraded deployment: deviation naming the ending release", func(t *testing.T) {
		cfg := cleartextConfig(t, "0.0.0.0")
		migrateADR112DB(t, cfg, 1)
		captureSCIMLog(t)
		if err := enforceCleartextRule(cfg); err != nil {
			t.Fatalf("release N upgraded deployment must only warn: %v", err)
		}
		o := observeTransportCertificate(cfg, cleartextBuildVersion(), cleartextRuleSoftened.Load(), never)
		if len(o.CleartextListeners) != 1 || !strings.Contains(o.CleartextListeners[0], "HTTP listener on 0.0.0.0") {
			t.Fatalf("cleartext listeners %v", o.CleartextListeners)
		}
		if o.CleartextGraceEndsRelease != "v0.100.0" {
			t.Fatalf("grace end %q, want the release that ends it", o.CleartextGraceEndsRelease)
		}
	})
	t.Run("the release that ends the grace period: no grace wording", func(t *testing.T) {
		cfg := cleartextConfig(t, "0.0.0.0")
		migrateADR112DB(t, cfg, 1)
		setCleartextBuildVersion(t, "v0.100.0")
		if err := enforceCleartextRule(cfg); err == nil {
			t.Fatal("v0.100.0 must refuse to start")
		}
		// Were such a configuration reported anyway (a start that refused cannot
		// serve the posture), it is a plain finding, not a deviation.
		o := observeTransportCertificate(cfg, "v0.100.0", true, never)
		if len(o.CleartextListeners) != 1 || o.CleartextGraceEndsRelease != "" {
			t.Fatalf("observation %+v, want cleartext with no grace", o)
		}
	})
	t.Run("one release before the end still has it", func(t *testing.T) {
		cfg := cleartextConfig(t, "0.0.0.0")
		o := observeTransportCertificate(cfg, "v0.99.9", true, never)
		if o.CleartextGraceEndsRelease != "v0.100.0" {
			t.Fatalf("v0.99.9 is inside the grace period, got %q", o.CleartextGraceEndsRelease)
		}
	})
	t.Run("cleartext that this boot did not soften is no deviation", func(t *testing.T) {
		cfg := cleartextConfig(t, "0.0.0.0")
		o := observeTransportCertificate(cfg, "v0.98.0", false, never)
		if len(o.CleartextListeners) != 1 || o.CleartextGraceEndsRelease != "" {
			t.Fatalf("observation %+v: only a softened start is inside the grace period", o)
		}
	})
	t.Run("a build without a release version has no grace period", func(t *testing.T) {
		cfg := cleartextConfig(t, "0.0.0.0")
		o := observeTransportCertificate(cfg, "dev", true, never)
		if o.CleartextGraceEndsRelease != "" {
			t.Fatalf("a dev build must not report a grace period, got %q", o.CleartextGraceEndsRelease)
		}
	})
}

// The reading is wired into the core: removing the step would leave the control
// Unknown on every real server without any other test noticing.
func TestWireTransportCertificate_IsAStep(t *testing.T) {
	want := reflect.ValueOf(wireTransportCertificate).Pointer()
	for _, s := range coreWiringSteps {
		if reflect.ValueOf(s).Pointer() == want {
			return
		}
	}
	t.Fatal("wireTransportCertificate is not in coreWiringSteps")
}
