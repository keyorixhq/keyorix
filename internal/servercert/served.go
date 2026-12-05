package servercert

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"sync"
)

// The certificate a listener serves is held by its source (a private-ca leaf in
// memory, a byo or legacy pair in a reloader), so a report about it cannot re-read
// a file. ListenerCertificate records each listener's GetCertificate here and
// ServedLeaf asks it, which is the one place the compliance control and the crypto
// inventory (CBOM) read the live certificate from (ADR-126 2.12).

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

// ErrNoServedCertificate is returned by ServedLeaf when no listener serves a
// certificate from a source this package builds: TLS is off, the proxy source is
// in use, or the certificate comes from auto_cert, which issues on demand for a
// client's server name and has no leaf to read ahead of a handshake.
var ErrNoServedCertificate = errors.New("no listener serves a certificate this server can read")

// ServedLeaf returns the leaf certificate the server's TLS listeners serve right
// now: the HTTP listener's, or the gRPC listener's when HTTP serves none. It
// parses the public certificate only; the private key of the pair is never read
// or returned.
func ServedLeaf() (*x509.Certificate, error) {
	served.mu.Lock()
	get := served.get["HTTP"]
	if get == nil {
		get = served.get["gRPC"]
	}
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
