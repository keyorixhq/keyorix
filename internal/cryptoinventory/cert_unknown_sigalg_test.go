package cryptoinventory

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ecdsaWithSHA256OID is the DER encoding (tag, length, value) of
// 1.2.840.10045.4.3.2. unknownECDSAOID is the same length with the last arc
// changed to one Go does not map to a SignatureAlgorithm, so the certificate
// still parses (the signature is not verified at parse time) but reports
// x509.UnknownSignatureAlgorithm.
var (
	ecdsaWithSHA256OID = []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02}
	unknownECDSAOID    = []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x63}
)

// unknownSigAlgCertPEM returns a PEM certificate whose signatureAlgorithm OID
// (in both the TBSCertificate and the outer structure) is not one Go knows.
func unknownSigAlgCertPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "unknown-sigalg.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	require.Equal(t, 2, bytes.Count(der, ecdsaWithSHA256OID), "fixture must carry the signature OID twice (TBS and outer)")
	der = bytes.ReplaceAll(der, ecdsaWithSHA256OID, unknownECDSAOID)

	parsed, err := x509.ParseCertificate(der)
	require.NoError(t, err, "the edited certificate must still parse")
	require.Equal(t, x509.UnknownSignatureAlgorithm, parsed.SignatureAlgorithm, "fixture must be signed under an unknown OID")
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// x509.UnknownSignatureAlgorithm stringifies as "0"; that must not reach the
// inventory as an algorithm name, because the CBOM then emits a
// signatureAlgorithmRef pointing at an algorithm component named "0".
func TestCertInfo_UnknownSignatureAlgorithmIsEmpty(t *testing.T) {
	infos, err := certificatesFromPEM(unknownSigAlgCertPEM(t), 1)
	require.NoError(t, err)
	require.Len(t, infos, 1)
	assert.Empty(t, infos[0].SignatureAlgorithm)
	assert.Equal(t, "ECDSA-P256", infos[0].KeyAlgorithm, "key algorithm is unaffected")
}

func TestCertInfo_KnownSignatureAlgorithmUnchanged(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "known.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	assert.Equal(t, "ECDSA-SHA256", DescribeCertificate(c).SignatureAlgorithm)
}

func TestCBOM_CertificateSignedUnderUnknownOIDHasNoSignatureAlgorithmRef(t *testing.T) {
	infos, err := certificatesFromPEM(unknownSigAlgCertPEM(t), 1)
	require.NoError(t, err)
	a := certAsset("tls.unknown-sigalg", "unknown sigalg", ClassTLSCertificate, infos[0])
	doc := renderCBOM(t, Inventory{Assets: []Asset{a}})

	var certs int
	for _, c := range doc.Components {
		switch c.CryptoProperties.AssetType {
		case "certificate":
			certs++
			require.NotNil(t, c.CryptoProperties.Certificate)
			assert.Empty(t, c.CryptoProperties.Certificate.SignatureAlgorithmRef)
		case "algorithm":
			assert.NotEqual(t, "0", c.Name, "no algorithm component may be named after UnknownSignatureAlgorithm's String()")
		}
	}
	require.Equal(t, 1, certs)
	assert.NotContains(t, a.Notes, "signed with 0")
	assert.NotContains(t, a.Notes, "signed with ", "an unknown signature algorithm must not be reported as a name")
}
