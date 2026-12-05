package main

import (
	"crypto/x509"
	"errors"
	"fmt"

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
		return observeTransportCertificate(cfg, cleartextBuildVersion(), cleartextRuleSoftened.Load(), servercert.ServedLeaf)
	})
	return nil
}

// observeTransportCertificate reports the server's own transport security as
// plain data, from the configuration and the live certificate source (served).
// buildVersion and softened decide whether cleartext on the network is inside the
// ADR-126 upgrade grace period: this boot softened the refusal, and this release
// is still before the one that ends the grace period.
//
// It reads the public leaf only. No key, and no fingerprint, enters the result.
func observeTransportCertificate(cfg *config.Config, buildVersion string, softened bool, served func() (*x509.Certificate, error)) core.TransportCertificateObservation {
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

	// The acme source is not wired into the listeners yet (ADR-126 PR-11): they
	// serve the legacy pair, which is not the certificate source acme names, so
	// reporting it would describe a certificate nobody chose.
	if certs.Source == config.CertSourceACME {
		o.Unobservable = "server.certificates.source is acme, which this build does not serve yet, so there is no certificate from it to read"
		return o
	}

	leaf, err := served()
	switch {
	case errors.Is(err, servercert.ErrNoServedCertificate):
		o.Unobservable = "no certificate is readable ahead of a handshake (auto_cert issues one on demand for the name a client asks for)"
	case err != nil:
		o.Unobservable = err.Error()
	default:
		o.Certificate = transportCertificate(leaf, certs.Names)
	}
	return o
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
