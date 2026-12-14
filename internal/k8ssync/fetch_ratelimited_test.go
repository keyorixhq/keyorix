package k8ssync

// The per-principal rate limit is on by default, so a client that reuses one
// credential for many requests sees 429. The fetcher honours Retry-After and retries
// its idempotent GETs a bounded number of times; it never turns a 429 into an
// ErrUpstreamGone (that would wipe a synced Secret) and never ignores the context.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rateLimitedKeyorix answers 429 with Retry-After: 1 to the first limited requests
// (any route), then serves the three routes of one fetch.
func rateLimitedKeyorix(t *testing.T, limited int64) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) <= limited {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limit exceeded"}`))
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/environments"):
			_, _ = w.Write([]byte(`{"data":{"environments":[{"ID":3,"Name":"production"}]}}`))
		case r.URL.Path == "/api/v1/secrets/by-name":
			_, _ = w.Write([]byte(`{"data":{"id":9,"project_id":7,"environment_id":3,"name":"db"}}`))
		default:
			_, _ = w.Write([]byte(`{"data":{"value":"p4ss","secret":{"id":9,"project_id":7,"environment_id":3}}}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &requests
}

// TestFetcher_RetriesAfter429 pins that a 429 with Retry-After is waited out and the
// fetch then succeeds, instead of surfacing an error for the sync pass.
func TestFetcher_RetriesAfter429(t *testing.T) {
	srv, requests := rateLimitedKeyorix(t, 2)

	start := time.Now()
	v, err := NewKeyorixFetcher(srv.URL, "tok", 7).Fetch(context.Background(), "production/db")
	require.NoError(t, err)
	assert.Equal(t, []byte("p4ss"), v)
	assert.Equal(t, int64(2+maxFetchRequestsFirstCall), requests.Load(), "two limited answers, then the three routes of one fetch")
	assert.GreaterOrEqual(t, time.Since(start), 2*time.Second, "Retry-After: 1 must be honoured before each retry")
}

// TestFetcher_429NeverWipes: whatever the 429 count, the error is none of the
// sentinels that make the engine remove a synced Secret.
func TestFetcher_429NeverWipes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	_, err := NewKeyorixFetcher(srv.URL, "tok", 7).Fetch(context.Background(), "production/db")
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrUpstreamGone))
	assert.False(t, errors.Is(err, ErrUnauthorized))
}

// TestFetcher_429WaitHonoursContext: cancelling the context during the Retry-After
// wait returns promptly, well before the header's wait is over.
func TestFetcher_429WaitHonoursContext(t *testing.T) {
	srv, requests := rateLimitedKeyorix(t, 1000)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := NewKeyorixFetcher(srv.URL, "tok", 7).Fetch(ctx, "production/db")
	require.Error(t, err)
	assert.Less(t, time.Since(start), 900*time.Millisecond, "the wait must end with the context, not after Retry-After")
	assert.Equal(t, int64(1), requests.Load(), "no second request once the context is done")
}
