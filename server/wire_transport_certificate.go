package main

import (
	"crypto/x509"
	"errors"
	"fmt"
	"log"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/cryptoinventory"
	"github.com/keyorixhq/keyorix/internal/localca"
	"github.com/keyorixhq/keyorix/internal/servercert"
)

// wireTransportCertificate is a core wiring step (coreWiringSteps in main.go):
// it lets the transport-certificate compliance control (ADR-126 2.12, #5080)
// read what this server serves. The reader runs at posture time, so the listeners
// need not exist yet.
func wireTransportCertificate(cw *coreWiring) error {
	cfg, coreService := cw.cfg, cw.core
	coreService.SetTransportCertificateObserver(func() core.TransportCertificateObservation {
		return observeTransportCertificate(cfg, cleartextBuildVersion(), cleartextRuleSoftened.Load(), servercert.ServedLeafOf)
	})
	return nil
}

// observeTransportCertificate reports the server's own transport security as
// plain data, from the configuration and the live certificate source (served,
// asked once per enabled TLS listener: each listener serves its own certificate,
// and one that serves none readable is reported as such, never as the other's).
// buildVersion and softened decide whether cleartext on the network is inside the
// ADR-126 upgrade grace period: this boot softened the refusal, and this release
// is still before the one that ends the grace period.
//
// It reads the public leaf only. No key, and no fingerprint, enters the result.
func observeTransportCertificate(cfg *config.Config, buildVersion string, softened bool, served func(listener string) (*x509.Certificate, error)) core.TransportCertificateObservation {
	certs := cfg.Server.Certificates
	o := core.TransportCertificateObservation{
		Source: certs.Source,
		TLSEnabled: (cfg.Server.HTTP.Enabled && cfg.Server.HTTP.TLS.Enabled) ||
			(cfg.Server.GRPC.Enabled && cfg.Server.GRPC.TLS.Enabled),
	}

	for _, e := range servercert.CleartextOnNetwork(cfg) {
		o.CleartextListeners = append(o.CleartextListeners, fmt.Sprintf("the %s listener on %s", e.Listener, e.Host))
	}
	if len(o.CleartextListeners) > 0 {
		if open, _ := servercert.CleartextGraceOpen(buildVersion); open && softened {
			o.CleartextGraceEndsRelease = servercert.CleartextGraceEndsRelease
		}
		return o
	}
	if certs.Source == config.CertSourceProxy || !o.TLSEnabled {
		return o
	}

	// Every source that serves a certificate (private-ca, byo, acme, legacy)
	// registers its hook through servercert.ListenerCertificate, so one reading
	// serves them all. A listener with no source registered is Unobservable below,
	// never described by another source's certificate.
	for _, listener := range servercert.EnabledTLSListeners(cfg) {
		l := core.TransportListenerCertificate{Listener: listener}
		leaf, err := served(listener)
		switch {
		case errors.Is(err, servercert.ErrNoServedCertificate) && listenerAutoCert(cfg, listener):
			l.Unobservable = "no certificate is readable ahead of a handshake (auto_cert issues one on demand for the name a client asks for)"
		case errors.Is(err, servercert.ErrNoServedCertificate):
			l.Unobservable = "the listener registered no certificate source this server can read"
		case errors.As(err, new(*servercert.UnobservableError)):
			// A state of the source (e.g. no ACME certificate obtained yet), read
			// on every posture: reported, not logged.
			l.Unobservable = err.Error()
		case err != nil:
			// The source's own error stays in the server log, not in the posture detail.
			log.Printf("transport-certificate: the %s listener's certificate source failed: %v", listener, err)
			l.Unobservable = "the certificate source returned an error (cause in the server log)"
		default:
			l.Certificate = transportCertificate(leaf, namesToCheck(certs, leaf))
		}
		o.Listeners = append(o.Listeners, l)
	}
	return o
}

func listenerAutoCert(cfg *config.Config, listener string) bool {
	if listener == "gRPC" {
		return cfg.Server.GRPC.TLS.AutoCert
	}
	return cfg.Server.HTTP.TLS.AutoCert
}

// namesToCheck is the configured names the served leaf must cover. Under acme
// each name has a certificate of its own (autocert issues one per domain) and
// the leaf reader (acmecert.Source.CachedLeaf) returns a leaf only after it
// checked every name's own certificate covers that name; the leaf it returns is
// the one expiring first, so only the names that leaf covers are checked on it.
// A leaf that covers none of them is checked against all (a Gap, never a pass
// on an empty list). Every other source serves one certificate for all names.
func namesToCheck(certs config.CertificatesConfig, leaf *x509.Certificate) []string {
	if certs.Source != config.CertSourceACME {
		return certs.Names
	}
	var out []string
	for _, n := range certs.Names {
		if leaf.VerifyHostname(n) == nil {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return certs.Names
	}
	return out
}

// transportCertificate is the public description of leaf, with the configured
// names checked against its SANs the way a TLS client checks them.
func transportCertificate(leaf *x509.Certificate, configured []string) *core.TransportCertificate {
	info := cryptoinventory.DescribeCertificate(leaf)
	tc := &core.TransportCertificate{
		NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter,
		KeyAlgorithm: info.KeyAlgorithm, KeySizeBits: info.KeySizeBits,
	}
	if len(configured) == 0 {
		return tc
	}
	names, err := localca.ParseNames(configured)
	if err != nil {
		// Validated at load, so not reachable; if it ever is, the names were not
		// judged and the control says so (NamesChecked stays false).
		return tc
	}
	tc.NamesChecked = true
	for _, n := range names.All() {
		if leaf.VerifyHostname(n) != nil {
			tc.MissingNames = append(tc.MissingNames, n)
		}
	}
	return tc
}
