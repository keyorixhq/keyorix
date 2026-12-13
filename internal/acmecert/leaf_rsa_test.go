package acmecert

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// rsaCertPEM is certPEM with an RSA key: the entry autocert stores under
// "<domain>+rsa" for a client without ECDSA support.
func rsaCertPEM(t *testing.T, domain string, notAfter time.Time) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: domain}, DNSNames: []string{domain},
		NotBefore: notAfter.Add(-90 * 24 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	var buf bytes.Buffer
	require.NoError(t, pem.Encode(&buf, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	require.NoError(t, pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return buf.Bytes()
}

// TestCachedLeaf_RSAOnlyEntry: autocert keeps the certificate for a client
// without ECDSA support under "<domain>+rsa", apart from the ECDSA one every
// other client gets. A name with only an RSA entry has no certificate for those
// clients (the server orders one at their next handshake), so it is never
// reported as served: Unobservable with a reason that says RSA-only, whether
// the RSA entry is valid or not usable. With both entries the ECDSA one is the
// one reported. Nothing is written and the CA is not contacted.
func TestCachedLeaf_RSAOnlyEntry(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	const other = "api.keyorix.com"
	cases := []struct {
		name    string
		domains []string
		seed    func(t *testing.T, src *Source)
		want    string // reason; "" means a leaf
		keyType string // of the leaf, when there is one
	}{
		{name: "RSA entry only", domains: []string{testDomain},
			seed: func(t *testing.T, src *Source) {
				put(t, src, testDomain+"+rsa", rsaCertPEM(t, testDomain, now.Add(60*24*time.Hour)))
			},
			want: "only an RSA certificate for demo.keyorix.com is in acme_cache"},
		{name: "RSA entry only, expired", domains: []string{testDomain},
			seed: func(t *testing.T, src *Source) {
				put(t, src, testDomain+"+rsa", rsaCertPEM(t, testDomain, now.Add(-time.Hour)))
			},
			want: "no ACME certificate for demo.keyorix.com has been obtained from ca.corp.example yet"},
		{name: "RSA entry only, another name's", domains: []string{testDomain},
			seed: func(t *testing.T, src *Source) {
				put(t, src, testDomain+"+rsa", rsaCertPEM(t, other, now.Add(60*24*time.Hour)))
			},
			want: "no ACME certificate for demo.keyorix.com has been obtained from ca.corp.example yet"},
		{name: "second name has only RSA", domains: []string{testDomain, other},
			seed: func(t *testing.T, src *Source) {
				put(t, src, testDomain, certPEM(t, testDomain, now.Add(60*24*time.Hour)))
				put(t, src, other+"+rsa", rsaCertPEM(t, other, now.Add(60*24*time.Hour)))
			},
			want: "only an RSA certificate for api.keyorix.com is in acme_cache"},
		{name: "ECDSA and RSA entries", domains: []string{testDomain},
			seed: func(t *testing.T, src *Source) {
				put(t, src, testDomain, certPEM(t, testDomain, now.Add(60*24*time.Hour)))
				put(t, src, testDomain+"+rsa", rsaCertPEM(t, testDomain, now.Add(10*24*time.Hour)))
			},
			keyType: "ECDSA"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src, db, ct := leafSource(t, now, c.domains...)
			c.seed(t, src)
			before := cacheRows(t, db)
			leaf, err := src.CachedLeaf()
			if c.want != "" {
				require.Nil(t, leaf, "an RSA-only name must never be reported as served")
				requireUnobservable(t, err, c.want)
			} else {
				require.NoError(t, err)
				require.Equal(t, c.keyType, leaf.PublicKeyAlgorithm.String()[:len(c.keyType)])
			}
			require.Zero(t, ct.n.Load(), "CachedLeaf contacted the CA")
			require.Equal(t, before, cacheRows(t, db), "CachedLeaf wrote to acme_cache")
		})
	}
}
