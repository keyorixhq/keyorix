package keyorix

// The per-principal rate limit is on by default, so the operator (one credential, many
// KeyorixSecrets) sees 429. FetchValueInfo honours Retry-After and retries its GET a
// bounded number of times; the context ends the wait.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func rateLimitedServer(t *testing.T, limited int64) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) <= limited {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limit exceeded"}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"secret":{"Name":"db"},"value":"p4ss"}}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &requests
}

func TestClient_RetriesAfter429(t *testing.T) {
	srv, requests := rateLimitedServer(t, 2)

	start := time.Now()
	v, err := New(srv.URL, "tok").FetchValue(context.Background(), "app/production/db")
	require.NoError(t, err)
	assert.Equal(t, []byte("p4ss"), v)
	assert.Equal(t, int64(3), requests.Load(), "two limited answers, then the value")
	assert.GreaterOrEqual(t, time.Since(start), 2*time.Second, "Retry-After: 1 must be honoured before each retry")
}

func TestClient_429WaitHonoursContext(t *testing.T) {
	srv, requests := rateLimitedServer(t, 1000)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := New(srv.URL, "tok").FetchValue(ctx, "app/production/db")
	require.Error(t, err)
	assert.Less(t, time.Since(start), 900*time.Millisecond, "the wait must end with the context, not after Retry-After")
	assert.Equal(t, int64(1), requests.Load(), "no second request once the context is done")
}
