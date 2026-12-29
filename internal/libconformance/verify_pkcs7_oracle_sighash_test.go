package libconformance

import (
	"bytes"
	"testing"

	"github.com/digitorus/pkcs7"
)

// TestPKCS7VerifyOracleECDSAHashFollowsSignatureOID pins the shape behind a
// false positive of the FAIL-CLOSED oracle: an attribute-less token whose
// SignerInfo digestAlgorithm (SHA-384) differs from the hash named by its
// ecdsa-with-SHA256 signature OID. The signature is a valid ECDSA signature
// over the content with SHA-256, the digestAlgorithm is unused without signed
// attributes, so the oracle must not report "ECDSA signature does not verify".
// The token is built by this test (no fuzz crasher bytes).
func TestPKCS7VerifyOracleECDSAHashFollowsSignatureOID(t *testing.T) {
	pki := cachedPKCS7SeedPKI(t)
	der := buildSeedToken(t, seedSpec{
		content: seedContent,
		signers: []seedSignerCfg{{leaf: pki.p256, noAttr: true, skipSigningTime: true}},
	})

	sha256OID := []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01}
	sha384OID := []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02}
	if n := bytes.Count(der, sha256OID); n == 0 {
		t.Fatalf("built token carries no SHA-256 digest OID to replace")
	}
	patched := bytes.ReplaceAll(der, sha256OID, sha384OID)

	p7, err := pkcs7.Parse(patched)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(p7.Signers) != 1 || !p7.Signers[0].DigestAlgorithm.Algorithm.Equal(pkcs7.OIDDigestAlgorithmSHA384) {
		t.Fatalf("token was not rewritten to digestAlgorithm SHA-384")
	}
	if len(p7.Signers[0].AuthenticatedAttributes) != 0 {
		t.Fatalf("token has authenticated attributes; the shape needs none")
	}
	if err := p7.Verify(); err != nil {
		t.Fatalf("Verify rejects the mixed-hash token (premise of this test): %v", err)
	}
	if msg := verifyAcceptedFacts(p7); msg != "" {
		t.Fatalf("oracle false positive on a valid ECDSA signature: %s", msg)
	}

	// The oracle must still flag a wrong signature over the same shape.
	p7.Content = seedOtherContent
	if msg := verifyAcceptedFacts(p7); msg == "" {
		t.Fatalf("oracle accepted a signature over different content")
	}
}
