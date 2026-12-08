// wire_transport_certificate_acme_test.go -- source acme through the
// transport-certificate control (ADR-126 2.12, #5219): it is read from the
// registered source like private-ca and byo, never reported as "not served yet".
package main

import (
	"crypto/x509"
	"errors"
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
	// autocert issues one certificate per name, and the leaf reader
	// (acmecert.Source.CachedLeaf) returns a leaf only once every name's own
	// certificate covers it, a name without one being Unobservable there
	// (TestCachedLeaf_ReadsTheCacheOnly). The leaf it returns (the one expiring
	// first) is judged on the names it covers; one covering none is judged on
	// all of them.
	t.Run("two names, one certificate each: the leaf is judged on its own name", func(t *testing.T) {
		o := observeTransportCertificate(tlsConfig(config.CertSourceACME, "keyorix.example.com", "other.example.com"), "v0.99.0", false, servedLeaf(good))
		if c := onlyListener(t, o).Certificate; c == nil || !c.NamesChecked || len(c.MissingNames) != 0 {
			t.Fatalf("observation %+v, want keyorix.example.com checked and covered", o)
		}
	})
	t.Run("a leaf covering none of the configured names is reported against all", func(t *testing.T) {
		o := observeTransportCertificate(tlsConfig(config.CertSourceACME, "other.example.com", "third.example.com"), "v0.99.0", false, servedLeaf(good))
		if c := onlyListener(t, o).Certificate; c == nil || !c.NamesChecked || strings.Join(c.MissingNames, ",") != "other.example.com,third.example.com" {
			t.Fatalf("observation %+v, want both names missing", o)
		}
	})
	t.Run("the source holds no certificate it would serve: its reason, no log line", func(t *testing.T) {
		logs := captureACMELog(t)
		const why = "no ACME certificate for keyorix.example.com has been obtained from ca.example yet"
		o := observeTransportCertificate(tlsConfig(config.CertSourceACME, "keyorix.example.com"), "v0.99.0", false, func(string) (*x509.Certificate, error) {
			return nil, &servercert.UnobservableError{Reason: why}
		})
		if l := onlyListener(t, o); l.Certificate != nil || l.Unobservable != why {
			t.Fatalf("observation %+v, want the source's reason", o)
		}
		if logs.Len() != 0 {
			t.Fatalf("an unobservable state was logged: %q", logs.String())
		}
	})
	t.Run("a source failure is not a state: fixed text, cause logged", func(t *testing.T) {
		logs := captureACMELog(t)
		o := observeTransportCertificate(tlsConfig(config.CertSourceACME, "keyorix.example.com"), "v0.99.0", false, func(string) (*x509.Certificate, error) {
			return nil, errors.New("acme cache: entry keyorix.example.com does not decrypt with this server's key")
		})
		if l := onlyListener(t, o); l.Certificate != nil || l.Unobservable != "the certificate source returned an error (cause in the server log)" {
			t.Fatalf("observation %+v, want the fixed text", o)
		}
		if !strings.Contains(logs.String(), "does not decrypt with this server's key") {
			t.Fatalf("the source failure was not logged: %q", logs.String())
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
