package oidcverify

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/cabundle"
	"github.com/keyorixhq/keyorix/internal/cabundle/cabundletest"
)

// privateCAJWKS serves one RSA signing key (kid "k1") behind TLS signed by a
// throwaway CA, and returns the server and that CA as roots added to the
// system pool (what server/idp_trust.go hands the resolver).
func privateCAJWKS(t *testing.T) (*cabundletest.PrivateCAServer, *x509.CertPool) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	body, err := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}}})
	require.NoError(t, err)
	srv := cabundletest.NewPrivateCAServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	roots, err := cabundle.AddedToSystemRoots([]*x509.Certificate{srv.CA})
	require.NoError(t, err)
	return srv, roots
}

// The key fetch to an issuer behind a private CA fails on the system roots and
// succeeds when the resolver is given that issuer's bundle. Roots are per
// issuer: a second issuer pointing at the same server without a bundle still
// fails, so one entry's bundle never widens another entry's trust.
func TestJWKSResolver_PrivateCAIssuer_NeedsItsBundle(t *testing.T) {
	srv, roots := privateCAJWKS(t)
	uris := map[string]string{"https://with.example": srv.URL + "/jwks", "https://without.example": srv.URL + "/jwks"}

	plain, err := NewHTTPJWKSResolver(uris)
	require.NoError(t, err)
	_, err = plain.Key(context.Background(), "https://with.example", "k1")
	require.Error(t, err)
	_, untrusted := errors.AsType[*tls.CertificateVerificationError](err)
	assert.True(t, untrusted, "red without the bundle must be the certificate-verification failure, got %v", err)

	r, err := NewHTTPJWKSResolverWithRoots(uris, map[string]*x509.CertPool{"https://with.example": roots})
	require.NoError(t, err)
	k, err := r.Key(context.Background(), "https://with.example", "k1")
	require.NoError(t, err)
	assert.IsType(t, &rsa.PublicKey{}, k)
	require.NoError(t, r.Probe(context.Background(), "https://with.example"))

	err = r.Probe(context.Background(), "https://without.example")
	require.Error(t, err)
	_, untrusted = errors.AsType[*tls.CertificateVerificationError](err)
	assert.True(t, untrusted, "an issuer without a bundle keeps the system roots only, got %v", err)
}

// The per-issuer client keeps the link-local dial guard, redirect policy and
// timeout of the shared transport; only RootCAs differs.
func TestJWKSResolver_RootsKeepTransportPolicy(t *testing.T) {
	_, roots := privateCAJWKS(t)
	r, err := NewHTTPJWKSResolverWithRoots(map[string]string{"i": "https://idp.example/jwks", "j": "https://idp.example/jwks"},
		map[string]*x509.CertPool{"i": roots})
	require.NoError(t, err)
	withRoots, without := r.clients["i"], r.clients["j"]
	for _, c := range []*http.Client{withRoots, without} {
		require.NotNil(t, c.CheckRedirect)
		assert.Equal(t, 10*time.Second, c.Timeout)
		tr := c.Transport.(*http.Transport)
		assert.NotNil(t, tr.DialContext, "the link-local dial guard must survive the clone")
	}
	trRoots := withRoots.Transport.(*http.Transport)
	require.NotNil(t, trRoots.TLSClientConfig)
	assert.Same(t, roots, trRoots.TLSClientConfig.RootCAs)
	assert.GreaterOrEqual(t, trRoots.TLSClientConfig.MinVersion, uint16(0x0303))
	assert.Same(t, jwksEgressTransport, without.Transport, "an issuer without a bundle keeps the shared transport and the system roots")
	assert.NotSame(t, jwksEgressTransport, trRoots, "the shared transport is cloned, never modified")
	if tc := jwksEgressTransport.TLSClientConfig; tc != nil {
		assert.Nil(t, tc.RootCAs, "the shared transport must not gain the bundle")
	}
}

func TestJWKSResolver_RootsForUnknownIssuerRefused(t *testing.T) {
	_, roots := privateCAJWKS(t)
	_, err := NewHTTPJWKSResolverWithRoots(map[string]string{"i": "https://idp.example/jwks"}, map[string]*x509.CertPool{"other": roots})
	require.Error(t, err)
}
