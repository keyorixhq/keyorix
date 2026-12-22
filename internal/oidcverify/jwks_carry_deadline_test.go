package oidcverify

// jwks_carry_deadline_test.go: the deadline of a JWKS key kept by carryOver
// (#5607) is its original fetch time plus jwksCacheTTL plus jwksStaleGrace and
// is never extended.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A key kept through the real fetch path carries the deadline of the fetch that
// actually parsed it; a kid rotated to a parseable key is not a carried key.
func TestJWKSRefetch_KeptKeyDeadlineIsOriginal(t *testing.T) {
	t.Parallel()
	a, _ := rsa.GenerateKey(rand.Reader, 2048)
	b, _ := rsa.GenerateKey(rand.Reader, 2048)
	bad := refetchJWK("k1", "sig", &a.PublicKey)
	bad["n"] = nil
	srv := &refetchServer{}
	srv.set(refetchSet(refetchJWK("k1", "sig", &a.PublicKey), refetchJWK("k2", "sig", &b.PublicKey)), false)
	ts := httptest.NewServer(srv)
	defer ts.Close()
	r, err := NewHTTPJWKSResolver(map[string]string{"https://iss": ts.URL})
	require.NoError(t, err)
	aged := primeAndAge(t, r, "k1")

	srv.set(refetchSet(bad, refetchJWK("k2", "sig", &b.PublicKey)), false)
	_, err = r.Key(context.Background(), "https://iss", "k1")
	require.NoError(t, err)
	r.mu.Lock()
	assertCarriedUntil(t, r.cache["https://iss"], "k1", aged.Add(jwksCacheTTL+jwksStaleGrace))
	r.cache["https://iss"].fetchedAt = time.Now().Add(-(jwksCacheTTL + time.Second))
	r.lastFetchAttempt["https://iss"] = time.Now().Add(-2 * jwksMinRefetchInterval)
	r.mu.Unlock()

	srv.set(refetchSet(refetchJWK("k1", "sig", &b.PublicKey)), false)
	got, err := r.Key(context.Background(), "https://iss", "k1")
	require.NoError(t, err)
	assert.Equal(t, &b.PublicKey, got)
	r.mu.Lock()
	assertCarriedUntil(t, r.cache["https://iss"], "k1", time.Time{})
	r.mu.Unlock()
}

// assertCarriedUntil checks the carried deadline of kid in e; a zero want means
// kid must not be a carried key.
func assertCarriedUntil(t *testing.T, e *jwksEntry, kid string, want time.Time) {
	t.Helper()
	got, carried := e.carriedUntil[kid]
	if want.IsZero() {
		assert.False(t, carried, "%s must not be a carried key", kid)
		return
	}
	assert.True(t, carried && got.Equal(want), "a kept key lives to its original fetch time + TTL + stale grace (%v), got %v", want, got)
}

// A kept key's deadline is never extended: carrying it again keeps the original
// deadline, and once the deadline passes the key is neither served nor carried.
func TestJWKSRefetch_CarriedKeyDeadlineNotExtended(t *testing.T) {
	t.Parallel()
	a, _ := rsa.GenerateKey(rand.Reader, 2048)
	fetched := time.Now().Add(-jwksCacheTTL)
	deadline := fetched.Add(jwksCacheTTL + jwksStaleGrace)
	first := &jwksEntry{keys: map[string]any{"k1": &a.PublicKey}, fetchedAt: fetched}
	unparsed := map[string]bool{"k1": true}

	second := carryOver(first, map[string]any{"k2": 2}, unparsed, time.Now())
	require.Contains(t, second.keys, "k1")
	require.True(t, second.carriedUntil["k1"].Equal(deadline))

	third := carryOver(second, map[string]any{"k2": 2}, unparsed, deadline.Add(-time.Second))
	require.True(t, third.carriedUntil["k1"].Equal(deadline), "a re-carried key keeps its original deadline")
	_, ok := third.key("k1", deadline.Add(-time.Second))
	assert.True(t, ok)
	_, ok = third.key("k1", deadline)
	assert.False(t, ok, "a carried key is not served at or past its deadline")

	fourth := carryOver(third, map[string]any{"k2": 2}, unparsed, deadline)
	assert.NotContains(t, fourth.keys, "k1", "a carried key is not carried past its deadline")

	// A fresh lookup on a fresh entry still honours the carried deadline.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	r, err := NewHTTPJWKSResolver(map[string]string{"https://iss": srv.URL})
	require.NoError(t, err)
	r.mu.Lock()
	r.cache["https://iss"] = &jwksEntry{keys: map[string]any{"k1": &a.PublicKey}, fetchedAt: time.Now(),
		carriedUntil: map[string]time.Time{"k1": time.Now().Add(-time.Second)}}
	r.mu.Unlock()
	_, err = r.Key(context.Background(), "https://iss", "k1")
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "status 500") || strings.Contains(err.Error(), "k1"), err.Error())
}
