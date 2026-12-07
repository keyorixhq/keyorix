// wire_transport_certificate_acme_test.go -- source acme through the
// transport-certificate control (ADR-126 2.12, #5219): it is read from the
// registered source like private-ca and byo, never reported as "not served yet".
package main

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/servercert"
)

func TestObserveTransportCertificate_ACMEReadsTheServedLeaf(t *testing.T) {
	good := testLeaf(t, 60*24*time.Hour, []string{"keyorix.example.com"}, nil)

	t.Run("a registered source: a real verdict from the served leaf", func(t *testing.T) {
		o := observeTransportCertificate(tlsConfig(config.CertSourceACME, "keyorix.example.com"), "v0.99.0", false, servedLeaf(good))
		l := onlyListener(t, o)
		if o.Unobservable != "" || l.Unobservable != "" || l.Certificate == nil {
			t.Fatalf("observation %+v, want the served leaf read", o)
		}
		if o.Source != config.CertSourceACME || !l.Certificate.NamesChecked || len(l.Certificate.MissingNames) != 0 ||
			!l.Certificate.NotAfter.Equal(good.NotAfter) || l.Certificate.KeyAlgorithm != "ECDSA-P256" {
			t.Fatalf("certificate %+v, want the acme leaf's key, not-after and covered names", l.Certificate)
		}
	})
	t.Run("a configured name the served leaf does not cover is reported", func(t *testing.T) {
		o := observeTransportCertificate(tlsConfig(config.CertSourceACME, "keyorix.example.com", "other.example.com"), "v0.99.0", false, servedLeaf(good))
		if c := onlyListener(t, o).Certificate; c == nil || len(c.MissingNames) != 1 || c.MissingNames[0] != "other.example.com" {
			t.Fatalf("observation %+v, want other.example.com missing", o)
		}
	})
	t.Run("no source registered: unobservable per listener, never a certificate", func(t *testing.T) {
		o := observeTransportCertificate(tlsConfig(config.CertSourceACME, "keyorix.example.com"), "v0.99.0", false, func(string) (*x509.Certificate, error) {
			return nil, servercert.ErrNoServedCertificate
		})
		l := onlyListener(t, o)
		if l.Certificate != nil || !strings.Contains(l.Unobservable, "no certificate source") || strings.Contains(l.Unobservable, "yet") {
			t.Fatalf("observation %+v, want an unobservable listener, no certificate", o)
		}
	})
}
