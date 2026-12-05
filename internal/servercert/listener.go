package servercert

import (
	"crypto/tls"
	"fmt"
	"log"
	"strings"
	"sync/atomic"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/tlsreload"
	"github.com/keyorixhq/keyorix/internal/version"
)

// ListenerCertificate returns the GetCertificate hook of one TLS listener
// (inst is cfg.Server.HTTP or cfg.Server.GRPC; listener is "HTTP" or "gRPC").
//
//   - No server.certificates block (legacy): the listener's own tls.cert_file
//     and tls.key_file through tlsreload, unvalidated, exactly as before.
//
//   - source byo: the byo pair, checked by NewBYOReloader at start and on every
//     change (ADR-126 2.5); the listener's own cert_file/key_file are not used,
//     and a log line says so when they name other files. auto_cert on the
//     listener contradicts byo and is refused.
//
//   - source private-ca: the process-wide renewing source registered with
//     UsePrivateCA (internal/privateca, ADR-126 2.3); none registered is an
//     error, never a fallback to the listener's files.
//
//   - source acme: the process-wide ACME source registered with UseACME
//     (internal/acmecert, ADR-126 2.6), on both listeners; none registered is
//     an error, never a fallback.
//
// Source proxy has no TLS listener. The caller handles legacy auto_cert
// before this.
//
// The hook that is returned is also recorded for ServedLeafOf, which the compliance
// control and the crypto inventory read the live certificate through.
func ListenerCertificate(cfg *config.Config, inst config.ServerInstanceConfig, listener string, ev Events) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), error) {
	get, err := listenerCertificate(cfg, inst, listener, ev)
	if err != nil {
		// A listener that failed to build serves nothing: forget an earlier hook
		// so a report never reads a certificate this listener no longer serves.
		get = nil
	}
	RegisterServed(listener, get)
	return get, err
}

func listenerCertificate(cfg *config.Config, inst config.ServerInstanceConfig, listener string, ev Events) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), error) {
	switch cfg.Server.Certificates.Source {
	case config.CertSourcePrivateCA:
		return privateCACertificate(inst, listener)
	case config.CertSourceACME:
		return acmeCertificate(inst, listener)
	}
	if cfg.Server.Certificates.Source != config.CertSourceBYO {
		r, err := tlsreload.New(inst.TLS.CertFile, inst.TLS.KeyFile)
		if err != nil {
			return nil, err
		}
		return r.GetCertificate, nil
	}
	key := "server." + strings.ToLower(listener) + ".tls"
	if inst.TLS.AutoCert {
		return nil, fmt.Errorf("%s.auto_cert is on but server.certificates.source is byo: turn auto_cert off to serve the byo certificate, or use source acme", key)
	}
	byo := cfg.Server.Certificates.BYO
	if (inst.TLS.CertFile != "" && inst.TLS.CertFile != byo.CertFile) || (inst.TLS.KeyFile != "" && inst.TLS.KeyFile != byo.KeyFile) {
		log.Printf("%s.cert_file/key_file (%s, %s) are not used: server.certificates.source is byo, so the %s listener serves %s",
			key, inst.TLS.CertFile, inst.TLS.KeyFile, listener, byo.CertFile)
	}
	r, err := NewBYOReloader(cfg.Server.Certificates, version.BuildDate, listener, ev)
	if err != nil {
		return nil, err
	}
	return r.GetCertificate, nil
}

// privateCAGetCert is the private-ca source's GetCertificate, set once at boot
// before the listeners are built.
var privateCAGetCert atomic.Pointer[func(*tls.ClientHelloInfo) (*tls.Certificate, error)]

// UsePrivateCA registers the private-ca certificate source both listeners
// serve (nil clears it). The server calls it after internal/privateca opened
// the CA and issued the first leaf.
func UsePrivateCA(get func(*tls.ClientHelloInfo) (*tls.Certificate, error)) {
	if get == nil {
		privateCAGetCert.Store(nil)
		return
	}
	privateCAGetCert.Store(&get)
}

func privateCACertificate(inst config.ServerInstanceConfig, listener string) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), error) {
	key := "server." + strings.ToLower(listener) + ".tls"
	if inst.TLS.AutoCert {
		return nil, fmt.Errorf("%s.auto_cert is on but server.certificates.source is private-ca: turn auto_cert off to serve the private CA's certificate, or use source acme", key)
	}
	if inst.TLS.CertFile != "" || inst.TLS.KeyFile != "" {
		log.Printf("%s.cert_file/key_file are not used: server.certificates.source is private-ca, so the %s listener serves a certificate from the private CA", key, listener)
	}
	get := privateCAGetCert.Load()
	if get == nil {
		return nil, fmt.Errorf("server.certificates.source is private-ca but the private CA is not open: the %s listener has no certificate to serve", listener)
	}
	return *get, nil
}

// acmeGetCert is the ACME source's GetCertificate, set once at boot before
// the listeners are built.
var acmeGetCert atomic.Pointer[func(*tls.ClientHelloInfo) (*tls.Certificate, error)]

// UseACME registers the ACME certificate source both listeners serve (nil
// clears it). The server calls it after internal/acmecert built the source.
func UseACME(get func(*tls.ClientHelloInfo) (*tls.Certificate, error)) {
	if get == nil {
		acmeGetCert.Store(nil)
		return
	}
	acmeGetCert.Store(&get)
}

func acmeCertificate(inst config.ServerInstanceConfig, listener string) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), error) {
	key := "server." + strings.ToLower(listener) + ".tls"
	if inst.TLS.AutoCert {
		return nil, fmt.Errorf("%s.auto_cert is on but server.certificates.source is acme: source acme replaces auto_cert; turn it off", key)
	}
	if inst.TLS.CertFile != "" || inst.TLS.KeyFile != "" {
		log.Printf("%s.cert_file/key_file are not used: server.certificates.source is acme, so the %s listener serves the ACME certificate", key, listener)
	}
	get := acmeGetCert.Load()
	if get == nil {
		return nil, fmt.Errorf("server.certificates.source is acme but the ACME source is not running: the %s listener has no certificate to serve", listener)
	}
	return *get, nil
}
