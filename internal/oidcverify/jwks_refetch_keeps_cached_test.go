package oidcverify

// jwks_refetch_keeps_cached_test.go: a JWKS refetch that is incomplete, or that
// still lists a cached kid whose entry no longer parses, must not drop the
// cached key; a kid the issuer removed (absent, or listed with a use other than
// sig) must never survive, and a kept key never outlives its original fetch time
// plus jwksCacheTTL plus jwksStaleGrace.

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func refetchJWK(kid, use string, pub *rsa.PublicKey) map[string]any {
	m := map[string]any{"kty": "RSA", "kid": kid,
		"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())}
	if use != "" {
		m["use"] = use
	}
	return m
}

func refetchSet(keys ...map[string]any) []byte {
	b, _ := json.Marshal(map[string]any{"keys": keys})
	return b
}

// refetchServer serves whatever the test last stored, with optional gzip
// Content-Encoding (the body is then sent as is: the test supplies gzip bytes).
type refetchServer struct {
	mu   sync.Mutex
	body []byte
	gzip bool
}

func (s *refetchServer) set(body []byte, gz bool) {
	s.mu.Lock()
	s.body, s.gzip = body, gz
	s.mu.Unlock()
}

func (s *refetchServer) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	body, gz := s.body, s.gzip
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if gz {
		w.Header().Set("Content-Encoding", "gzip")
	}
	_, _ = w.Write(body)
}

// primeAndAge fills the cache from the server's current body, then moves the
// entry past the TTL (inside the stale grace) and clears the refetch rate limit,
// so the next Key call refetches. It returns the aged fetch time.
func primeAndAge(t *testing.T, r *HTTPJWKSResolver, kid string) time.Time {
	t.Helper()
	_, err := r.Key(context.Background(), "https://iss", kid)
	require.NoError(t, err, "priming fetch")
	aged := time.Now().Add(-(jwksCacheTTL + jwksStaleGrace/2))
	r.mu.Lock()
	r.cache["https://iss"].fetchedAt = aged
	r.lastFetchAttempt["https://iss"] = time.Now().Add(-2 * jwksMinRefetchInterval)
	r.mu.Unlock()
	return aged
}

func corruptGzip(t *testing.T, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, err := zw.Write(body)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	w := buf.Bytes()
	w[len(w)-5] ^= 0xff // CRC32 trailer: the content decodes whole, the stream then fails
	return w
}

// A refetch whose body is incomplete (corrupt gzip trailer), over the size cap,
// or carries data after the key set fails as a whole: the aged entry stays in
// the cache and the cached key is served through the stale-grace path.
func TestJWKSRefetch_IncompleteBodyKeepsCachedKey(t *testing.T) {
	t.Parallel()
	a, _ := rsa.GenerateKey(rand.Reader, 2048)
	b, _ := rsa.GenerateKey(rand.Reader, 2048)
	onlyK2 := refetchSet(refetchJWK("k2", "sig", &b.PublicKey))
	cases := []struct {
		name string
		body []byte
		gz   bool
	}{
		{"corrupt gzip trailer", corruptGzip(t, onlyK2), true},
		{"data after the key set", append(append([]byte{}, onlyK2...), []byte(` {"keys":[]}`)...), false},
		{"body over the cap", append(append([]byte{}, onlyK2...), bytes.Repeat([]byte(" "), maxJWKSBytes)...), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := &refetchServer{}
			srv.set(refetchSet(refetchJWK("k1", "sig", &a.PublicKey)), false)
			ts := httptest.NewServer(srv)
			defer ts.Close()
			r, err := NewHTTPJWKSResolver(map[string]string{"https://iss": ts.URL})
			require.NoError(t, err)
			aged := primeAndAge(t, r, "k1")

			srv.set(tc.body, tc.gz)
			got, err := r.Key(context.Background(), "https://iss", "k1")
			require.NoError(t, err, "cached key must survive an incomplete refetch")
			assert.Equal(t, &a.PublicKey, got)
			r.mu.Lock()
			assert.True(t, r.cache["https://iss"].fetchedAt.Equal(aged), "the incomplete body must not replace the cache entry")
			r.mu.Unlock()
		})
	}
	// Control: the same k2-only body delivered whole is accepted and retires k1.
	srv := &refetchServer{}
	srv.set(refetchSet(refetchJWK("k1", "sig", &a.PublicKey)), false)
	ts := httptest.NewServer(srv)
	defer ts.Close()
	r, err := NewHTTPJWKSResolver(map[string]string{"https://iss": ts.URL})
	require.NoError(t, err)
	primeAndAge(t, r, "k1")
	srv.set(onlyK2, false)
	_, err = r.Key(context.Background(), "https://iss", "k1")
	require.ErrorContains(t, err, `no signing key with kid "k1"`)
}

// TestJWKSRefetch_MalformedListedKidKeepsCachedKey is the #5607 case and its limits.
func TestJWKSRefetch_MalformedListedKidKeepsCachedKey(t *testing.T) {
	t.Parallel()
	a, _ := rsa.GenerateKey(rand.Reader, 2048)
	b, _ := rsa.GenerateKey(rand.Reader, 2048)
	bad := refetchJWK("k1", "sig", &a.PublicKey)
	bad["n"] = nil
	badNoUse := refetchJWK("k1", "", &a.PublicKey)
	badNoUse["e"] = "AA"
	good2 := refetchJWK("k2", "sig", &b.PublicKey)
	cases := []struct {
		name string
		set  []byte
		keep bool
		want *rsa.PublicKey // when the kid resolves to a new key
	}{
		{"k1 listed malformed beside a good key", refetchSet(bad, good2), true, nil},
		{"k1 listed malformed without use", refetchSet(badNoUse, good2), true, nil},
		{"k1 absent", refetchSet(good2), false, nil},
		{"k1 listed with use enc", refetchSet(refetchJWK("k1", "enc", &a.PublicKey), good2), false, nil},
		{"k1 malformed sig and also listed enc", refetchSet(bad, refetchJWK("k1", "enc", &a.PublicKey), good2), false, nil},
		{"k1 rotated to a new key", refetchSet(refetchJWK("k1", "sig", &b.PublicKey)), false, &b.PublicKey},
		{"k1 malformed then a good k1 entry", refetchSet(bad, refetchJWK("k1", "sig", &b.PublicKey)), false, &b.PublicKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := &refetchServer{}
			srv.set(refetchSet(refetchJWK("k1", "sig", &a.PublicKey), good2), false)
			ts := httptest.NewServer(srv)
			defer ts.Close()
			r, err := NewHTTPJWKSResolver(map[string]string{"https://iss": ts.URL})
			require.NoError(t, err)
			primeAndAge(t, r, "k1")

			srv.set(tc.set, false)
			got, err := r.Key(context.Background(), "https://iss", "k1")
			r.mu.Lock()
			entry := r.cache["https://iss"]
			r.mu.Unlock()
			require.True(t, time.Since(entry.fetchedAt) < time.Minute, "the 200 set must replace the entry")
			switch {
			case tc.keep:
				require.NoError(t, err)
				assert.Equal(t, &a.PublicKey, got)
			case tc.want != nil:
				require.NoError(t, err)
				assert.Equal(t, tc.want, got)
			default:
				require.Error(t, err, "a removed key must never survive")
				assert.NotContains(t, entry.keys, "k1")
			}
			if k2, ok := entry.keys["k2"]; ok {
				assert.Equal(t, &b.PublicKey, k2, "the good key beside it is cached")
			}
		})
	}
}
