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

//
// The ACME source's GetCertificate answers only a hello that names a server, and
// answering it may order a certificate. For it ListenerCertificate also records a
// read-only leaf reader (RegisterServedLeaf), which ServedLeafOf asks instead.

var served struct {
	mu     sync.Mutex
	get    map[string]func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	leaf   map[string]func() (*x509.Certificate, error)
	leaves map[string]func() []ServedLeaf
}

// ServedLeaf is the certificate a listener serves for one name (acme issues one
// per configured name), or the reason there is none for it: Err is as a leaf
// reader returns it (an *UnobservableError for a state, any other error for a
// failure). Name is empty for a source that serves one certificate for all names.
type ServedLeaf struct {
	Name string
	Leaf *x509.Certificate
	Err  error
}

// RegisterServed records the GetCertificate hook a listener ("HTTP" or "gRPC")
// serves; nil forgets it. Either way it forgets the listener's leaf reader, so a
// reader never outlives the hook it describes. ListenerCertificate calls it for
// every listener it builds; it is exported for tests of the readers.
func RegisterServed(listener string, get func(*tls.ClientHelloInfo) (*tls.Certificate, error)) {
	served.mu.Lock()
	defer served.mu.Unlock()
	delete(served.leaf, listener)
	delete(served.leaves, listener)
	if get == nil {
		delete(served.get, listener)
		return
	}
	if served.get == nil {
		served.get = map[string]func(*tls.ClientHelloInfo) (*tls.Certificate, error){}
	}
	served.get[listener] = get
}

// RegisterServedLeaf records a read-only reader of the leaf a listener serves,
// for a source whose GetCertificate cannot be asked without a client's name
// (acme). It must not issue, order or contact anything, and must return the
// public certificate only. A listener without a registered hook (RegisterServed)
// keeps none. Exported for tests of the readers.
func RegisterServedLeaf(listener string, leaf func() (*x509.Certificate, error)) {
	served.mu.Lock()
	defer served.mu.Unlock()
	if leaf == nil || served.get[listener] == nil {
		delete(served.leaf, listener)
		return
	}
	if served.leaf == nil {
		served.leaf = map[string]func() (*x509.Certificate, error){}
	}
	served.leaf[listener] = leaf
}

// RegisterServedLeaves records a read-only reader of the certificate a listener
// serves for each of its names, beside the leaf reader (RegisterServedLeaf) and
// under the same contract: it must not issue, order or contact anything and must
// return public certificates only. ServedLeavesOf asks it. A listener without a
// registered hook (RegisterServed) keeps none. Exported for tests of the readers.
func RegisterServedLeaves(listener string, leaves func() []ServedLeaf) {
	served.mu.Lock()
	defer served.mu.Unlock()
	if leaves == nil || served.get[listener] == nil {
		delete(served.leaves, listener)
		return
	}
	if served.leaves == nil {
		served.leaves = map[string]func() []ServedLeaf{}
	}
	served.leaves[listener] = leaves
}

// UnobservableError is returned by a leaf reader when the source works but holds
// no certificate it would serve (none obtained yet, or the one it holds is
// expired, not yet valid or does not cover its name). Reason is fixed text
// naming no secret; a report shows it as is and does not log it, since it is a
// state, not a failure, and is read on every report.
type UnobservableError struct{ Reason string }

func (e *UnobservableError) Error() string { return e.Reason }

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

// ServedLeavesOf returns the certificate the listener serves for each name it
// has one for: one entry per name when the listener has a per-name reader
// (acme, RegisterServedLeaves), otherwise the single ServedLeafOf with an empty
// Name. The error is ServedLeafOf's for a listener with nothing readable; a name
// that has no certificate is an entry with Err, not an error of the whole.
func ServedLeavesOf(listener string) ([]ServedLeaf, error) {
	served.mu.Lock()
	leaves := served.leaves[listener]
	served.mu.Unlock()
	if leaves != nil {
		if l := leaves(); len(l) > 0 {
			return l, nil
		}
	}
	leaf, err := ServedLeafOf(listener)
	if err != nil {
		return nil, err
	}
	return []ServedLeaf{{Leaf: leaf}}, nil
}

// ServedLeafOf returns the leaf certificate the listener ("HTTP" or "gRPC")
// serves right now. It parses the public certificate only; the private key of
// the pair is never read or returned. A listener with a leaf reader
// (RegisterServedLeaf) is read through it, never through its GetCertificate.
func ServedLeafOf(listener string) (*x509.Certificate, error) {
	served.mu.Lock()
	get, leafOf := served.get[listener], served.leaf[listener]
	served.mu.Unlock()
	if leafOf != nil {
		leaf, err := leafOf()
		if err == nil && leaf == nil {
			return nil, errors.New("the certificate source returned no certificate")
		}
		return leaf, err
	}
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
