// Package testpki builds the certificate shape an ADR-126 private-ca server presents
// (root, issuer, leaf; the server sends all three) for the CLI's trust tests. Only test
// files import it. It computes fingerprints with its own code, not apiclient's, so a test
// that compares the two checks the CLI's format instead of repeating it.
package testpki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// PKI is one private CA (root and issuer) and a leaf it issued.
type PKI struct {
	Root, Issuer, Leaf *x509.Certificate
	leafKey            *ecdsa.PrivateKey
}

// New creates a root, an issuer signed by it and a leaf for names (DNS names or IP
// literals) signed by the issuer. cn names the CA so two PKIs are told apart in errors.
func New(t testing.TB, cn string, names ...string) *PKI {
	t.Helper()
	now := time.Now()
	rootKey := newKey(t)
	root := sign(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn + " root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(5 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            1,
		KeyUsage:              x509.KeyUsageCertSign,
	}, nil, rootKey, rootKey)
	issuerKey := newKey(t)
	issuer := sign(t, &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: cn + " issuer"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(5 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, root, issuerKey, rootKey)
	leafKey := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: cn + " leaf"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	leaf := sign(t, tmpl, issuer, leafKey, issuerKey)
	return &PKI{Root: root, Issuer: issuer, Leaf: leaf, leafKey: leafKey}
}

// SelfSignedLeaf is the legacy `admin init` shape: one self-signed server certificate,
// not a CA. The returned PKI has only Leaf set.
func SelfSignedLeaf(t testing.TB, names ...string) *PKI {
	t.Helper()
	key := newKey(t)
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9),
		Subject:      pkix.Name{CommonName: "self-signed"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	return &PKI{Leaf: sign(t, tmpl, nil, key, key), leafKey: key}
}

// TLSCertificate is the chain the server presents: leaf, issuer, root (ADR-126 2.3).
func (p *PKI) TLSCertificate() tls.Certificate {
	chain := [][]byte{p.Leaf.Raw}
	if p.Issuer != nil {
		chain = append(chain, p.Issuer.Raw, p.Root.Raw)
	}
	return tls.Certificate{Certificate: chain, PrivateKey: p.leafKey, Leaf: p.Leaf}
}

// RootPEM is the root certificate as PEM.
func (p *PKI) RootPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.Root.Raw})
}

// Fingerprint is "SHA256:" and colon-separated upper-case hex of der, the form the
// server's banner prints.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return "SHA256:" + strings.Join(parts, ":")
}

// Server is an HTTPS test server whose presented chain can be swapped (a CA rotation,
// or an attacker in the path).
type Server struct {
	*httptest.Server
	cert atomic.Pointer[tls.Certificate]
}

// NewServer starts h over TLS presenting p's chain.
func NewServer(t testing.TB, p *PKI, h http.Handler) *Server {
	t.Helper()
	s := &Server{}
	s.Use(p)
	s.Server = httptest.NewUnstartedServer(h)
	// GetConfigForClient, not GetCertificate: httptest adds its own certificate to
	// TLS.Certificates, and without SNI (an IP address) Go serves that one instead.
	s.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*s.cert.Load()}}, nil
		},
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

// Use makes the server present p's chain from the next handshake on.
func (s *Server) Use(p *PKI) {
	c := p.TLSCertificate()
	s.cert.Store(&c)
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func sign(t testing.TB, tmpl, parent *x509.Certificate, key, parentKey *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
