package acmecert

import (
	"context"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/keyorixhq/keyorix/internal/servercert"
)

// cachedLeafTimeout bounds one CachedLeaf read (database selects only).
const cachedLeafTimeout = 5 * time.Second

// CachedLeaf returns the certificate the source serves, for the
// transport-certificate control and the crypto inventory (ADR-126 2.12). The
// listeners' GetCertificate cannot be asked for it: it needs a client's server
// name, and a miss there orders a certificate.
//
// It reads acme_cache only (Cache.load: one select and a decrypt per domain):
// no lease is taken, autocert is not called, the CA is not contacted, and
// nothing is written. It parses the public certificate of each domain's entry
// (the ECDSA one, which autocert serves to every client that supports it) and
// never returns the key, which is in the same entry and is cleared with it.
//
// autocert issues one certificate per domain and serves a cached one only when
// it is valid now and covers its domain (validCert); CachedLeaf applies the
// same rules, so an entry autocert would not serve is never reported as
// served. A domain without such an entry is a *servercert.UnobservableError
// with the reason, never a valid certificate. Otherwise it returns the leaf
// that expires first, so the verdict is that of the weakest certificate. It
// does not compare the cached key with the certificate as validCert does:
// entries are written by autocert from one key pair and sealed with their name
// as associated data, so a mixed entry does not decrypt.
//
// The "<domain>+rsa" entry autocert keeps for a client without ECDSA support is
// never returned as the served certificate: the entry above is the one nearly
// every client gets, and a name that has only an RSA entry has none for them
// (the server orders one at their next handshake). Such a name is
// Unobservable with a reason that says RSA-only (missing).
//
// A database or decrypt failure is returned as is (an error, not a state).
func (s *Source) CachedLeaf() (*x509.Certificate, error) {
	var first *x509.Certificate
	for _, l := range s.CachedLeaves() {
		if l.Err != nil {
			return nil, l.Err
		}
		if first == nil || l.Leaf.NotAfter.Before(first.NotAfter) {
			first = l.Leaf
		}
	}
	return first, nil
}

// CachedLeaves is CachedLeaf per name: one entry for each configured domain, in
// configuration order, each the certificate that domain is served (Leaf) or the
// reason it is not (Err, as CachedLeaf returns it). The crypto inventory lists
// every name from it, so a name that expires later than another is still seen.
// Same read-only contract as CachedLeaf; the reads share one timeout.
func (s *Source) CachedLeaves() []servercert.ServedLeaf {
	ctx, cancel := context.WithTimeout(context.Background(), cachedLeafTimeout)
	defer cancel()
	now := s.now()
	out := make([]servercert.ServedLeaf, 0, len(s.domains))
	for _, d := range s.domains {
		leaf, err := s.cachedLeafOf(ctx, d, now)
		out = append(out, servercert.ServedLeaf{Name: d, Leaf: leaf, Err: err})
	}
	return out
}

// cachedLeafOf is the certificate autocert serves for domain d at now, or why
// there is none.
func (s *Source) cachedLeafOf(ctx context.Context, d string, now time.Time) (*x509.Certificate, error) {
	data, _, err := s.cache.load(ctx, d)
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, s.missing(ctx, d, now)
	}
	leaf, err := leafOf(data)
	clear(data)
	if err != nil {
		return nil, fmt.Errorf("acme cache: entry %s: %w", d, err)
	}
	switch {
	case now.After(leaf.NotAfter):
		return nil, &servercert.UnobservableError{Reason: fmt.Sprintf("the ACME certificate for %s in acme_cache expired on %s and is not served; the server orders a new one at the next handshake for that name", d, leaf.NotAfter.UTC().Format("2006-01-02"))}
	case now.Before(leaf.NotBefore):
		return nil, &servercert.UnobservableError{Reason: fmt.Sprintf("the ACME certificate for %s in acme_cache is not valid until %s and is not served", d, leaf.NotBefore.UTC().Format("2006-01-02"))}
	case leaf.VerifyHostname(d) != nil:
		return nil, &servercert.UnobservableError{Reason: fmt.Sprintf("the ACME certificate in acme_cache under %s does not cover that name and is not served", d)}
	}
	return leaf, nil
}

// missing is the reason a domain with no ECDSA entry has no served certificate.
// When autocert holds a usable "<domain>+rsa" entry for it (valid now, covering
// the domain), the reason says RSA-only: that certificate is served only to a
// client without ECDSA support, so the name is still not reported as served. An
// unusable RSA entry is the same as none. It reads the cache only.
func (s *Source) missing(ctx context.Context, d string, now time.Time) error {
	data, _, err := s.cache.load(ctx, d+"+rsa")
	if err != nil {
		return err
	}
	if data != nil {
		leaf, err := leafOf(data)
		clear(data)
		if err == nil && !now.After(leaf.NotAfter) && !now.Before(leaf.NotBefore) && leaf.VerifyHostname(d) == nil {
			return &servercert.UnobservableError{Reason: fmt.Sprintf("only an RSA certificate for %s is in acme_cache (valid until %s, served only to clients without ECDSA support); there is none for other clients, so the server orders an ECDSA one at the next handshake for that name and none is reported as served", d, leaf.NotAfter.UTC().Format("2006-01-02"))}
		}
	}
	return &servercert.UnobservableError{Reason: fmt.Sprintf("no ACME certificate for %s has been obtained from %s yet (none in acme_cache), so the listeners serve none for that name", d, s.dirHost)}
}
