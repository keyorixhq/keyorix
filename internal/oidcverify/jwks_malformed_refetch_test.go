package oidcverify

// jwks_malformed_refetch_test.go: cache-state regression for keyorix issue #5607
// item 1. A 200 key set in which the key in use is malformed (same kid as a
// cached key) used to replace the whole cache entry and drop that key until the
// next successful fetch. The previously cached key must stay in service.
//
// Does NOT verify: key rotation timing, EC keys, or the item-2 questions of #5607.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func rsaJWKMap(kid string, pub *rsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "RSA", "kid": kid, "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

// refetchHarness serves bodyFn()'s key list and exposes a primed, aged resolver.
func refetchHarness(t *testing.T, bodyFn func() []map[string]any) (*HTTPJWKSResolver, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		b, _ := jsonMarshalKeys(bodyFn())
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	r, err := NewHTTPJWKSResolver(map[string]string{"https://iss": srv.URL})
	require.NoError(t, err)
	return r, &hits
}

func ageEntry(r *HTTPJWKSResolver, age time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cache["https://iss"].fetchedAt = time.Now().Add(-age)
	r.lastFetchAttempt["https://iss"] = time.Now().Add(-2 * jwksMinRefetchInterval)
}

func TestJWKSRefetch_MalformedKeyInUseKeepsCachedKey(t *testing.T) {
	k1, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	k2, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	var phase atomic.Int32 // 0 = good set, 1 = k1 malformed beside good k2, 2 = k1 retired
	r, hits := refetchHarness(t, func() []map[string]any {
		bad := rsaJWKMap("k1", &k1.PublicKey)
		bad["n"] = "!!not-base64!!"
		switch phase.Load() {
		case 1:
			return []map[string]any{bad, rsaJWKMap("k2", &k2.PublicKey)}
		case 2:
			return []map[string]any{rsaJWKMap("k2", &k2.PublicKey)}
		}
		return []map[string]any{rsaJWKMap("k1", &k1.PublicKey), rsaJWKMap("k2", &k2.PublicKey)}
	})
	ctx := context.Background()

	// prime
	got, err := r.Key(ctx, "https://iss", "k1")
	require.NoError(t, err)
	require.Equal(t, 0, k1.PublicKey.N.Cmp(got.(*rsa.PublicKey).N))
	require.EqualValues(t, 1, hits.Load())

	// age past the TTL (inside the stale grace) and serve the hostile set
	ageEntry(r, jwksCacheTTL+time.Second)
	phase.Store(1)
	got, err = r.Key(ctx, "https://iss", "k1")
	require.EqualValues(t, 2, hits.Load(), "the aged entry must have caused a refetch")
	require.NoError(t, err, "a malformed same-kid entry must not evict the cached key")
	require.Equal(t, 0, k1.PublicKey.N.Cmp(got.(*rsa.PublicKey).N), "the previously cached key, not an empty slot")
	k, err := r.Key(ctx, "https://iss", "k2")
	require.NoError(t, err, "the other good key of the new set is still published")
	require.NotNil(t, k)

	// control: a complete set that simply lacks k1 still retires it (rotation).
	ageEntry(r, jwksCacheTTL+time.Second)
	phase.Store(2)
	_, err = r.Key(ctx, "https://iss", "k1")
	require.Error(t, err, "a set that lacks the kid retires the key")
}

// A previous entry older than the stale grace must not be resurrected by a
// malformed refetch: the grace bound on stale keys still holds.
func TestJWKSRefetch_MalformedKeyDoesNotResurrectPastGrace(t *testing.T) {
	k1, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	k2, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	var bad atomic.Bool
	r, _ := refetchHarness(t, func() []map[string]any {
		m := rsaJWKMap("k1", &k1.PublicKey)
		if bad.Load() {
			m["n"] = "!!"
		}
		return []map[string]any{m, rsaJWKMap("k2", &k2.PublicKey)}
	})
	_, err = r.Key(context.Background(), "https://iss", "k1")
	require.NoError(t, err)
	ageEntry(r, jwksCacheTTL+jwksStaleGrace+time.Second)
	bad.Store(true)
	_, err = r.Key(context.Background(), "https://iss", "k1")
	require.Error(t, err)
}

func jsonMarshalKeys(keys []map[string]any) ([]byte, error) {
	return json.Marshal(map[string]any{"keys": keys})
}
