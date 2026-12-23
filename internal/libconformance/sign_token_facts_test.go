package libconformance

import (
	"crypto/x509"
	"testing"

	"github.com/digitorus/pkcs7"
)

// TestSignedTokenFactsHelper is the green check for checkSignedTokenFacts: it
// holds on a token signed the way FuzzPKCS7SignWithChain signs it, and the
// fixture is shown not to be vacuous (the token carries the intermediate but
// not the root). It does not exercise the failure path of the helper, which
// calls t.Fatalf.
func TestSignedTokenFactsHelper(t *testing.T) {
	pki := buildSignFuzzPKI(t)
	data := []byte("signed-token-facts")

	sd, err := pkcs7.NewSignedData(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := sd.AddSignerChain(pki.leaf, pki.leafKey, []*x509.Certificate{pki.intermediate}, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	der, err := sd.Finish()
	if err != nil {
		t.Fatal(err)
	}
	p7, err := pkcs7.Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	checkSignedTokenFacts(t, p7, data, pki.leaf, []*x509.Certificate{pki.intermediate})

	missing := false
	for _, c := range p7.Certificates {
		if c.Equal(pki.root) {
			missing = true
		}
	}
	if missing {
		t.Fatal("token unexpectedly carries the root; the missing-parent red case is vacuous")
	}
}
