package cryptoinventory

// #5314: a certificate signed under an OID Go does not know parses with
// x509.UnknownSignatureAlgorithm, whose String() is "0". The inventory used to carry
// that "0" as the signature algorithm, so the CBOM named a bogus algorithm "0" instead
// of the one the certificate declares. The OID is read from the certificate itself.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ecdsaSHA256OID is the DER content of 1.2.840.10045.4.3.2 (ecdsa-with-SHA256).
var ecdsaSHA256OID = []byte{0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02}

// unknownSigAlgCert returns a certificate whose signature algorithm OID is
// 1.2.840.10045.4.3.127, which crypto/x509 does not map to a SignatureAlgorithm. The
// DER is patched in place (same length, both the TBS and the outer copy), so the
// certificate still parses; its signature is no longer valid, which parsing does not check.
func unknownSigAlgCert(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "unknown-sigalg.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	require.Equal(t, 2, bytes.Count(der, ecdsaSHA256OID), "the signature OID appears in the TBS and in the outer copy")
	patched := bytes.ReplaceAll(der, ecdsaSHA256OID, append(ecdsaSHA256OID[:7:7], 0x7F))
	c, err := x509.ParseCertificate(patched)
	require.NoError(t, err)
	require.Equal(t, x509.UnknownSignatureAlgorithm, c.SignatureAlgorithm, "the fixture must really be an unknown algorithm")
	return c
}

func TestDescribeCertificate_UnknownSignatureOIDIsNamedByItsOID(t *testing.T) {
	ci := DescribeCertificate(unknownSigAlgCert(t))
	assert.NotEmpty(t, ci.SignatureAlgorithm)
	assert.NotEqual(t, "0", ci.SignatureAlgorithm, "x509's own rendering of an unknown algorithm is not a name")
	assert.Contains(t, ci.SignatureAlgorithm, "1.2.840.10045.4.3.127")
}

func TestCBOM_CertificateSignedUnderAnUnknownOIDKeepsItsSignatureAlgorithmRef(t *testing.T) {
	ci := DescribeCertificate(unknownSigAlgCert(t))
	inv := Inventory{Assets: []Asset{{
		ID: "tls.unknown-sigalg", Name: "unknown-sigalg", Class: ClassTLSCertificate, Primitive: "signature",
		Algorithm: ci.KeyAlgorithm, KeySizeBits: ci.KeySizeBits, Asymmetric: true, Certificate: &ci,
	}}}
	raw, err := inv.CBOM(CBOMOptions{})
	require.NoError(t, err)
	require.NoError(t, validate(t, compileCycloneDX16(t), raw), "the CBOM stays valid CycloneDX 1.6")
	doc := renderCBOM(t, inv)

	byRef := map[string]string{}
	for _, c := range doc.Components {
		if c.CryptoProperties.AssetType == "algorithm" {
			byRef[c.BomRef] = c.Name
		}
	}
	var seen int
	for _, c := range doc.Components {
		if c.CryptoProperties.Certificate == nil {
			continue
		}
		seen++
		ref := c.CryptoProperties.Certificate.SignatureAlgorithmRef
		require.NotEmpty(t, ref, "a certificate with a signature algorithm must reference it, known to Go or not")
		name, ok := byRef[ref]
		require.True(t, ok, "signatureAlgorithmRef %q must resolve to an algorithm component", ref)
		assert.Equal(t, ci.SignatureAlgorithm, name)
		assert.Contains(t, name, "1.2.840.10045.4.3.127")
	}
	require.Equal(t, 1, seen)
}
