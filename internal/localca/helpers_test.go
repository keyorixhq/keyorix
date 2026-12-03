package localca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"
	"time"
)

// testNow is the injected "present" for every test: after clockcheck's floor,
// far from any real clock reading.
var testNow = time.Date(2027, time.March, 1, 12, 0, 0, 0, time.UTC)

// testChain is a root/issuer/leaf chain built from the package's templates with
// plain crypto/x509, independent of the CreateCA/IssueLeaf code under test.
type testChain struct {
	rootKey, issuerKey, leafKey *ecdsa.PrivateKey
	root, issuer, leaf          *x509.Certificate
	rootDER, issuerDER, leafDER []byte
}

func genKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func sign(t testing.TB, tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, parentKey *ecdsa.PrivateKey) (*x509.Certificate, []byte) {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, parentKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return c, der
}

// buildChain signs a root, an issuer and a leaf for names at now.
func buildChain(t testing.TB, names []string, now time.Time) *testChain {
	t.Helper()
	c := &testChain{rootKey: genKey(t), issuerKey: genKey(t), leafKey: genKey(t)}
	rt, err := RootTemplate(names, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	c.root, c.rootDER = sign(t, rt, rt, &c.rootKey.PublicKey, c.rootKey)
	it, err := IssuerTemplate(names, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	c.issuer, c.issuerDER = sign(t, it, c.root, &c.issuerKey.PublicKey, c.rootKey)
	lt, err := LeafTemplate(names, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	c.leaf, c.leafDER = sign(t, lt, c.issuer, &c.leafKey.PublicKey, c.issuerKey)
	return c
}

// verifyX509 runs crypto/x509 itself (not this package's helpers) over the
// chain for one server name at now.
func (c *testChain) verifyX509(leaf *x509.Certificate, name string, now time.Time) error {
	roots := x509.NewCertPool()
	roots.AddCert(c.root)
	inter := x509.NewCertPool()
	inter.AddCert(c.issuer)
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		DNSName:       name,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err
}
