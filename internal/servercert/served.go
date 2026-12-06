package servercert

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"sync"

	"github.com/keyorixhq/keyorix/internal/config"
)

// The certificate a listener serves is held by its source (a private-ca leaf in
// memory, a byo or legacy pair in a reloader), so a report about it cannot re-read
// a file. ListenerCertificate records each listener's GetCertificate here and
// ServedLeafOf asks it, which is the one place the compliance control and the crypto
// inventory (CBOM) read the live certificate from (ADR-126 2.12). Each listener
// serves its own certificate (under the legacy source, its own tls.cert_file), so
// both readers walk EnabledTLSListeners and read every one: judging one listener
// for both would report a healthy HTTP certificate while gRPC serves an expired one.

var served struct {
	mu  sync.Mutex
	get map[string]func(*tls.ClientHelloInfo) (*tls.Certificate, error)
}

// RegisterServed records the GetCertificate hook a listener ("HTTP" or "gRPC")
// serves; nil forgets it. ListenerCertificate calls it for every listener it
// builds; it is exported for tests of the readers.
func RegisterServed(listener string, get func(*tls.ClientHelloInfo) (*tls.Certificate, error)) {
	served.mu.Lock()
	defer served.mu.Unlock()
	if get == nil {
		delete(served.get, listener)
		return
	}
	if served.get == nil {
		served.get = map[string]func(*tls.ClientHelloInfo) (*tls.Certificate, error){}
	}
	served.get[listener] = get
}

// ErrNoServedCertificate is returned by ServedLeafOf when the listener registered
// no certificate this package builds: it was not built, the proxy source is in
// use, or its certificate comes from auto_cert, which issues on demand for a
// client's server name and has no leaf to read ahead of a handshake.
var ErrNoServedCertificate = errors.New("the listener serves no certificate this server can read")

// EnabledTLSListeners names the listeners ("HTTP", "gRPC") that are enabled with
// TLS on, in that order: the ones whose served certificate a report must read.
func EnabledTLSListeners(cfg *config.Config) []string {
	var out []string
	for _, l := range []struct {
		name string
		inst config.ServerInstanceConfig
	}{{"HTTP", cfg.Server.HTTP}, {"gRPC", cfg.Server.GRPC}} {
		if l.inst.Enabled && l.inst.TLS.Enabled {
			out = append(out, l.name)
		}
	}
	return out
}

// ServedLeafOf returns the leaf certificate the listener ("HTTP" or "gRPC")
// serves right now. It parses the public certificate only; the private key of
// the pair is never read or returned.
func ServedLeafOf(listener string) (*x509.Certificate, error) {
	served.mu.Lock()
	get := served.get[listener]
	served.mu.Unlock()
	if get == nil {
		return nil, ErrNoServedCertificate
	}
	cert, err := get(&tls.ClientHelloInfo{})
	if err != nil {
		return nil, fmt.Errorf("the certificate source returned no certificate: %w", err)
	}
	if cert == nil {
		return nil, errors.New("the certificate source returned no certificate")
	}
	if cert.Leaf != nil {
		return cert.Leaf, nil
	}
	if len(cert.Certificate) == 0 {
		return nil, errors.New("the served certificate chain is empty")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("the served certificate cannot be read: %w", err)
	}
	return leaf, nil
}
