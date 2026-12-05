package cryptoinventory

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// liveLeaf is a server certificate held in memory, as a private-ca leaf is.
func liveLeaf(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "keyorix.lab.example"},
		DNSNames:  []string{"keyorix.lab.example"},
		NotBefore: riskNow.Add(-time.Hour), NotAfter: riskNow.Add(90 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return c, key
}

func transportAssetOf(t *testing.T, inv Inventory) Asset {
	t.Helper()
	for _, a := range inv.Assets {
		if a.ID == "tls.transport.http" {
			return a
		}
	}
	t.Fatalf("no tls.transport.http asset in %d assets", len(inv.Assets))
	return Asset{}
}

// The live server certificate is inventoried from the certificate source itself:
// algorithm, key size and not-after of the leaf being served, with no file behind it.
func TestBuild_TransportCertificateFromLiveLeaf(t *testing.T) {
	leaf, key := liveLeaf(t)
	ci := DescribeCertificate(leaf)
	inv := Build(Inputs{Transport: []TransportInput{{Source: "private-ca", Listener: "HTTP", Storage: "private CA leaf held in memory", Leaf: &ci}}}, DefaultPolicy(), riskNow)

	a := transportAssetOf(t, inv)
	assert.Equal(t, ClassTLSCertificate, a.Class)
	assert.Equal(t, "ECDSA-P256", a.Algorithm)
	assert.Equal(t, 256, a.KeySizeBits)
	require.NotNil(t, a.ExpiresAt)
	assert.True(t, a.ExpiresAt.Equal(leaf.NotAfter), "not-after is the served leaf's")
	assert.True(t, a.Risk.QuantumVulnerable, "a classical certificate key is scored as quantum-vulnerable")
	assert.NotContains(t, strings.Join(inv.Warnings, " "), "transport certificate")

	// Read-only and public: no key bytes, no PEM, and no fingerprint of anything.
	j, err := json.Marshal(inv)
	require.NoError(t, err)
	cbom, err := inv.CBOM(CBOMOptions{})
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	sum := sha256.Sum256(leaf.Raw)
	for name, doc := range map[string][]byte{"json": j, "cbom": cbom} {
		s := strings.ToLower(string(doc))
		assert.NotContains(t, s, "private key", name)
		assert.NotContains(t, s, "begin certificate", name)
		assert.NotContains(t, s, strings.ToLower(base64Std(keyDER)), name)
		assert.NotContains(t, s, hex.EncodeToString(keyDER), name)
		assert.NotContains(t, s, hex.EncodeToString(sum[:]), name, "no certificate fingerprint")
		assert.NotContains(t, s, "fingerprint", name)
	}
	assert.Contains(t, string(cbom), "ECDSA-P256")
}

func TestBuild_TransportCertificateByoNamesTheFileLocationsOnly(t *testing.T) {
	leaf, _ := liveLeaf(t)
	ci := DescribeCertificate(leaf)
	inv := Build(Inputs{Transport: []TransportInput{{Source: "byo", Listener: "HTTP", Storage: "certificate certs/server.crt; private key certs/server.key", Leaf: &ci}}}, DefaultPolicy(), riskNow)
	a := transportAssetOf(t, inv)
	assert.Contains(t, a.Storage, "certs/server.key", "the key is named by location only")
	assert.Contains(t, a.Name, "byo")
}

// A source that cannot be read stays in the inventory, scored by the fail-closed
// rule, with a warning; it is never dropped.
func TestBuild_TransportCertificateUnreadableIsReportedNotDropped(t *testing.T) {
	inv := Build(Inputs{Transport: []TransportInput{{Source: "private-ca", Listener: "HTTP", Err: "private CA: no server certificate is available"}}}, DefaultPolicy(), riskNow)
	a := transportAssetOf(t, inv)
	assert.Equal(t, "unknown", a.Algorithm)
	assert.NotEqual(t, LevelLow, a.Risk.Level, "an unreadable certificate cannot be assumed safe")
	assert.Contains(t, strings.Join(inv.Warnings, " "), "no server certificate is available")
}

// Behind a proxy Keyorix holds no transport certificate: a note, no asset.
func TestBuild_TransportProxyHoldsNoCertificate(t *testing.T) {
	inv := Build(Inputs{Transport: []TransportInput{{Source: "proxy"}}}, DefaultPolicy(), riskNow)
	for _, a := range inv.Assets {
		assert.NotContains(t, a.ID, "tls.transport")
	}
	assert.Contains(t, strings.Join(inv.Notes, " "), "proxy")
}

// Each listener's certificate is its own asset: a gRPC certificate that differs
// from (or, unreadable, fails beside) the HTTP one is never dropped.
func TestBuild_TransportCertificateOneAssetPerListener(t *testing.T) {
	leaf, _ := liveLeaf(t)
	ci := DescribeCertificate(leaf)
	inv := Build(Inputs{Transport: []TransportInput{
		{Source: "private-ca", Listener: "HTTP", Leaf: &ci},
		{Source: "private-ca", Listener: "gRPC", Err: "the listener serves no certificate this server can read"},
	}}, DefaultPolicy(), riskNow)
	byID := map[string]Asset{}
	for _, a := range inv.Assets {
		byID[a.ID] = a
	}
	require.Contains(t, byID, "tls.transport.http")
	require.Contains(t, byID, "tls.transport.grpc")
	assert.Equal(t, "ECDSA-P256", byID["tls.transport.http"].Algorithm)
	assert.Contains(t, byID["tls.transport.grpc"].Name, "gRPC listener")
	assert.Equal(t, "unknown", byID["tls.transport.grpc"].Algorithm)
	assert.Contains(t, strings.Join(inv.Warnings, " "), "of the gRPC listener could not be inspected")
}
