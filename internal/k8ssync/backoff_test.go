package k8ssync

// Unit tests of the 429 backoff helper. The same file lives in
// operator/internal/keyorix/backoff_test.go (package keyorix); keep the two in step.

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

func TestRetryAfterWait(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		header string
		want   time.Duration
		ok     bool
	}{
		"seconds":         {"3", 3 * time.Second, true},
		"zero":            {"0", 0, true},
		"http date":       {now.Add(7 * time.Second).Format(http.TimeFormat), 7 * time.Second, true},
		"date in past":    {now.Add(-time.Hour).Format(http.TimeFormat), 0, true},
		"absent":          {"", 0, false},
		"negative":        {"-1", 0, false},
		"garbage":         {"soon", 0, false},
		"fractional":      {"1.5", 0, false},
		"huge seconds":    {"99999999999", 0, false},
		"padded, seconds": {" 2 ", 2 * time.Second, true},
	} {
		t.Run(name, func(t *testing.T) {
			h := http.Header{}
			if tc.header != "" {
				h.Set("Retry-After", tc.header)
			}
			got, ok := retryAfterWait(h, now)
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestBackoffWaitBounds(t *testing.T) {
	now := time.Now()
	withHeader := func(v string) http.Header { h := http.Header{}; h.Set("Retry-After", v); return h }
	for range 200 {
		w := backoffWait(withHeader("4"), 1, now)
		assert.GreaterOrEqual(t, w, 4*time.Second)
		assert.LessOrEqual(t, w, 5*time.Second, "at most 25% jitter")

		assert.Equal(t, backoffMaxWait, backoffWait(withHeader("3600"), 1, now), "Retry-After is capped")
		assert.GreaterOrEqual(t, backoffWait(withHeader("0"), 1, now), backoffMinWait, "Retry-After: 0 is not a hot loop")

		w = backoffWait(http.Header{}, 3, now)
		assert.GreaterOrEqual(t, w, 2*time.Second, "no header: exponential from the base")
		assert.LessOrEqual(t, w, 2500*time.Millisecond)
		assert.Equal(t, backoffMaxWait, backoffWait(http.Header{}, 40, now), "exponent is bounded")
	}
}

func recordWaits(t *testing.T) *[]time.Duration {
	t.Helper()
	var waits []time.Duration
	orig := backoffSleep
	backoffSleep = func(ctx context.Context, d time.Duration) error {
		waits = append(waits, d)
		return ctx.Err()
	}
	t.Cleanup(func() { backoffSleep = orig })
	return &waits
}

func getReq(t *testing.T, url string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	require.NoError(t, err)
	return req
}

// TestDoWithBackoffBoundedAttempts: a server that always answers 429 gets exactly
// backoffMaxAttempts requests, with backoffMaxAttempts-1 waits, and the last 429 is
// returned to the caller untouched.
func TestDoWithBackoffBoundedAttempts(t *testing.T) {
	waits := recordWaits(t)
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	resp, err := doWithBackoff(context.Background(), srv.Client(), getReq(t, srv.URL))
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	assert.Equal(t, int64(backoffMaxAttempts), n.Load())
	assert.Len(t, *waits, backoffMaxAttempts-1)
	for _, w := range *waits {
		assert.GreaterOrEqual(t, w, 2*time.Second)
	}
}

// TestDoWithBackoffOnlyRetries429: other statuses are returned at once, and a write
// is never re-sent, even on 429.
func TestDoWithBackoffOnlyRetries429(t *testing.T) {
	waits := recordWaits(t)
	for _, tc := range []struct {
		method string
		status int
	}{
		{http.MethodGet, http.StatusServiceUnavailable},
		{http.MethodGet, http.StatusOK},
		{http.MethodPost, http.StatusTooManyRequests},
		{http.MethodPut, http.StatusTooManyRequests},
		{http.MethodDelete, http.StatusTooManyRequests},
	} {
		var n atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			n.Add(1)
			w.WriteHeader(tc.status)
		}))
		req, err := http.NewRequestWithContext(context.Background(), tc.method, srv.URL, nil)
		require.NoError(t, err)
		resp, err := doWithBackoff(context.Background(), srv.Client(), req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		srv.Close()
		assert.Equal(t, tc.status, resp.StatusCode)
		assert.Equal(t, int64(1), n.Load(), "%s %d: exactly one request", tc.method, tc.status)
	}
	assert.Empty(t, *waits)
}

// TestDoWithBackoffContext: a context that ends during the wait stops the retries and
// its error is returned.
func TestDoWithBackoffContext(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	orig := backoffSleep
	backoffSleep = func(ctx context.Context, _ time.Duration) error { cancel(); return ctx.Err() }
	defer func() { backoffSleep = orig }()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	require.NoError(t, err)
	resp, err := doWithBackoff(ctx, srv.Client(), req)
	assert.Nil(t, resp)
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, int64(1), n.Load())
}

// TestSleepCtx: the real wait returns early with the context's error.
func TestSleepCtx(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	require.ErrorIs(t, sleepCtx(ctx, time.Hour), context.DeadlineExceeded)
	assert.Less(t, time.Since(start), time.Second)
	require.NoError(t, sleepCtx(context.Background(), time.Millisecond))
}
