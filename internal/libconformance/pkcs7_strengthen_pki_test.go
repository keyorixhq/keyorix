package libconformance

// Shared fixtures: a multi-key-type PKI (ECDSA, RSA, Ed25519, ML-DSA,
// EKU-restricted, expired, not-yet-valid, issued by an intermediate) used by the
// constructed-scenario oracles of the verify and sign harnesses.
//
// What this does NOT cover: DSA keys (x509 cannot issue a DSA certificate), RSA-PSS
// signer OIDs, CRL/OCSP, name constraints, policies.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"sync"
	"testing"
	"time"
)

type strongLeaf struct {
	name   string
	cert   *x509.Certificate
	key    crypto.Signer
	nb, na time.Time
	eku    []x509.ExtKeyUsage
	viaInt bool // issued by the intermediate (needs it as a parent)
}

type strongPKI struct {
	root    *x509.Certificate
	rootKey *ecdsa.PrivateKey
	roots   *x509.CertPool
	inter   *x509.Certificate
	leaves  []strongLeaf
}

// indexes into strongPKI.leaves
const (
	leafPlain = iota
	leafCodeSigning
	leafTimeStamping
	leafExpired
	leafNotYetValid
	leafRSA
	leafEd25519
	leafMLDSA
	leafViaInter
	numLeaves
)

var (
	strongOnce sync.Once
	strongVal  *strongPKI
)

func strongDate(y int) time.Time { return time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC) }

func getStrongPKI(tb testing.TB) *strongPKI {
	tb.Helper()
	strongOnce.Do(func() { strongVal = buildStrongPKI(tb) })
	if strongVal == nil {
		tb.Fatal("strong PKI could not be built")
	}
	return strongVal
}

func buildStrongPKI(tb testing.TB) *strongPKI {
	must := func(err error) {
		if err != nil {
			tb.Fatalf("buildStrongPKI: %v", err)
		}
	}
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(900), Subject: pkix.Name{CommonName: "STR1 Root"},
		NotBefore: strongDate(2000), NotAfter: strongDate(2100),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	must(err)
	root, err := x509.ParseCertificate(der)
	must(err)
	intKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	intTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(901), Subject: pkix.Name{CommonName: "STR1 Intermediate"},
		NotBefore: strongDate(2000), NotAfter: strongDate(2100),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err = x509.CreateCertificate(rand.Reader, intTmpl, root, &intKey.PublicKey, rootKey)
	must(err)
	inter, err := x509.ParseCertificate(der)
	must(err)

	p := &strongPKI{root: root, rootKey: rootKey, roots: x509.NewCertPool(), inter: inter}
	p.roots.AddCert(root)

	ecKey := func() crypto.Signer {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(err)
		return k
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must(err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	must(err)

	specs := []strongLeaf{
		{name: "plain", key: ecKey(), nb: strongDate(2000), na: strongDate(2100)},
		{name: "codesigning", key: ecKey(), nb: strongDate(2000), na: strongDate(2100), eku: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}},
		{name: "timestamping", key: ecKey(), nb: strongDate(2000), na: strongDate(2100), eku: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}},
		{name: "expired", key: ecKey(), nb: strongDate(2001), na: strongDate(2002)},
		{name: "notyetvalid", key: ecKey(), nb: strongDate(2090), na: strongDate(2100)},
		{name: "rsa", key: rsaKey, nb: strongDate(2000), na: strongDate(2100)},
		{name: "ed25519", key: edKey, nb: strongDate(2000), na: strongDate(2100)},
		{name: "mldsa44", key: mlKey, nb: strongDate(2000), na: strongDate(2100)},
		{name: "viaintermediate", key: ecKey(), nb: strongDate(2000), na: strongDate(2100), viaInt: true},
	}
	for i := range specs {
		s := &specs[i]
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(1000 + i)), Subject: pkix.Name{CommonName: "STR1 Leaf " + s.name},
			NotBefore: s.nb, NotAfter: s.na, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: s.eku,
		}
		issuer, issuerKey := root, crypto.Signer(rootKey)
		if s.viaInt {
			issuer, issuerKey = inter, intKey
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, s.key.Public(), issuerKey)
		must(err)
		s.cert, err = x509.ParseCertificate(der)
		must(err)
	}
	p.leaves = specs
	return p
}
