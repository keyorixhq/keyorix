package httpsafe

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// flaky answers status (with retryAfter, if set) for the first n requests, then 200 "ok". It
// records every request body so a replay can be checked.
func flaky(t *testing.T, n int, status int, retryAfter string) (*httptest.Server, *atomic.Int32, *[]string) {
	t.Helper()
	var calls atomic.Int32
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		if int(calls.Add(1)) <= n {
			if retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte("slow down, secret-looking-body"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	return srv, &calls, &bodies
}

// recorder is a Sleep seam that records the waits instead of sleeping, and a zero Jitter.
type recorder struct{ waits []time.Duration }

func (r *recorder) sleep(_ context.Context, d time.Duration) error {
	r.waits = append(r.waits, d)
	return nil
}

func newRT(rec *recorder) RetryTransport {
	return RetryTransport{Sleep: rec.sleep, Jitter: func(int64) int64 { return 0 }}
}

func do(t *testing.T, rt http.RoundTripper, method, url, body string) (*http.Response, error) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, url, rd)
	if err != nil {
		t.Fatal(err)
	}
	return rt.RoundTrip(req)
}

func TestRetry_429ThenOK_Succeeds_HonoursRetryAfter(t *testing.T) {
	srv, calls, _ := flaky(t, 3, http.StatusTooManyRequests, "2")
	rec := &recorder{}
	resp, err := do(t, newRT(rec), http.MethodGet, srv.URL, "")
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 || calls.Load() != 4 {
		t.Fatalf("status=%d calls=%d, want 200 after 4 calls", resp.StatusCode, calls.Load())
	}
	if len(rec.waits) != 3 {
		t.Fatalf("waits=%v, want 3", rec.waits)
	}
	for _, w := range rec.waits {
		if w < 2*time.Second {
			t.Fatalf("waited %s, less than the server's Retry-After of 2s", w)
		}
	}
}

func TestRetry_503IsRetried(t *testing.T) {
	srv, calls, _ := flaky(t, 1, http.StatusServiceUnavailable, "")
	rec := &recorder{}
	resp, err := do(t, newRT(rec), http.MethodGet, srv.URL, "")
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || calls.Load() != 2 {
		t.Fatalf("status=%d calls=%d", resp.StatusCode, calls.Load())
	}
}

func TestRetry_OtherStatusesAreNotRetried(t *testing.T) {
	for _, code := range []int{http.StatusInternalServerError, http.StatusForbidden, http.StatusBadGateway} {
		srv, calls, _ := flaky(t, 5, code, "")
		rec := &recorder{}
		resp, err := do(t, newRT(rec), http.MethodGet, srv.URL, "")
		if err != nil {
			t.Fatalf("%d: %v", code, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != code || calls.Load() != 1 || len(rec.waits) != 0 {
			t.Fatalf("%d: status=%d calls=%d waits=%v, want one call, no waits", code, resp.StatusCode, calls.Load(), rec.waits)
		}
	}
}

func TestRetry_GivesUpAfterCapWithClearError(t *testing.T) {
	srv, calls, _ := flaky(t, 1000, http.StatusTooManyRequests, "1")
	rec := &recorder{}
	rt := newRT(rec)
	rt.MaxAttempts = 4
	_, err := do(t, rt, http.MethodPost, srv.URL+"/api/v1/secrets", `{"v":1}`)
	if err == nil {
		t.Fatal("want an error once the attempts are spent")
	}
	if calls.Load() != 4 {
		t.Fatalf("calls=%d, want exactly the 4-attempt cap", calls.Load())
	}
	for _, want := range []string{"HTTP 429", "gave up after 4 attempts", "rate limiting"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q lacks %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "secret-looking-body") {
		t.Fatalf("error repeats the response body: %q", err)
	}
}

func TestRetry_GivesUpWhenWaitWouldPassBudget(t *testing.T) {
	srv, calls, _ := flaky(t, 1000, http.StatusTooManyRequests, "3600")
	rec := &recorder{}
	_, err := do(t, newRT(rec), http.MethodGet, srv.URL, "")
	if err == nil || !strings.Contains(err.Error(), "retry budget") {
		t.Fatalf("err=%v, want a retry-budget error", err)
	}
	if calls.Load() != 1 || len(rec.waits) != 0 {
		t.Fatalf("calls=%d waits=%v: an hour-long Retry-After must not be slept", calls.Load(), rec.waits)
	}
}

func TestRetry_TotalWaitIsBounded(t *testing.T) {
	srv, _, _ := flaky(t, 1000, http.StatusTooManyRequests, "")
	rec := &recorder{}
	rt := newRT(rec)
	rt.MaxAttempts = 100
	rt.MaxTotalWait = 5 * time.Second
	if _, err := do(t, rt, http.MethodGet, srv.URL, ""); err == nil {
		t.Fatal("want an error")
	}
	var sum time.Duration
	for _, w := range rec.waits {
		sum += w
	}
	if sum > 5*time.Second {
		t.Fatalf("slept %s in total, over the 5s budget (%v)", sum, rec.waits)
	}
}

func TestRetry_BackoffGrowsWithoutRetryAfterAndJitterApplies(t *testing.T) {
	srv, _, _ := flaky(t, 3, http.StatusTooManyRequests, "")
	rec := &recorder{}
	rt := RetryTransport{Sleep: rec.sleep, Jitter: func(n int64) int64 { return n - 1 }, BaseDelay: time.Second}
	resp, err := do(t, rt, http.MethodGet, srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	// Max jitter: the waits are the ceilings 1s, 2s, 4s.
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}
	for i, w := range want {
		if rec.waits[i] != w {
			t.Fatalf("waits=%v, want %v", rec.waits, want)
		}
	}
	// Real jitter stays inside [ceiling/2, ceiling].
	rt2 := RetryTransport{BaseDelay: time.Second}
	for range 200 {
		d := rt2.backoff(2, time.Second, 0, false)
		if d < time.Second || d > 2*time.Second {
			t.Fatalf("attempt-2 backoff %s outside [1s,2s]", d)
		}
	}
}

func TestRetry_ContextCancelStopsTheWait(t *testing.T) {
	srv, calls, _ := flaky(t, 1000, http.StatusTooManyRequests, "30")
	ctx, cancel := context.WithCancel(t.Context())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, err := RetryTransport{}.RoundTrip(req)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v, want context.Canceled", err)
	}
	if time.Since(start) > 5*time.Second || calls.Load() != 1 {
		t.Fatalf("took %s with %d calls: the 30s wait was not interrupted", time.Since(start), calls.Load())
	}
}

func TestRetry_ReplaysRequestBody(t *testing.T) {
	srv, _, bodies := flaky(t, 2, http.StatusTooManyRequests, "0")
	rec := &recorder{}
	resp, err := do(t, newRT(rec), http.MethodPost, srv.URL, `{"name":"a"}`)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if len(*bodies) != 3 {
		t.Fatalf("server saw %d requests, want 3", len(*bodies))
	}
	for i, b := range *bodies {
		if b != `{"name":"a"}` {
			t.Fatalf("attempt %d body = %q, want the original body replayed", i+1, b)
		}
	}
}

func TestRetry_NonReplayableBodyIsNotRetried(t *testing.T) {
	srv, calls, _ := flaky(t, 5, http.StatusTooManyRequests, "0")
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL, io.NopCloser(strings.NewReader("x")))
	rec := &recorder{}
	resp, err := newRT(rec).RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 429 || calls.Load() != 1 {
		t.Fatalf("status=%d calls=%d, want the 429 returned after one call", resp.StatusCode, calls.Load())
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"", 0, false},
		{"5", 5 * time.Second, true},
		{" 0 ", 0, true},
		{"-3", 0, false},
		{"junk", 0, false},
		{"999999999", 0, false},
		{now.Add(7 * time.Second).Format(http.TimeFormat), 7 * time.Second, true},
		{now.Add(-time.Hour).Format(http.TimeFormat), 0, true},
	}
	for _, c := range cases {
		got, ok := parseRetryAfter(c.in, now)
		if got != c.want || ok != c.ok {
			t.Errorf("parseRetryAfter(%q) = %v,%v want %v,%v", c.in, got, ok, c.want, c.ok)
		}
	}
}
