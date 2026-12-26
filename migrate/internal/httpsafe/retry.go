package httpsafe

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Retry defaults. A 300-secret migration is a few thousand requests in a tight loop, so a server
// rate limit is met on the first run; the budget has to ride out one or two limiter windows
// without letting a dead or permanently throttled endpoint hold the run for minutes per item.
const (
	// DefaultRetryAttempts is the total number of tries for one request (the first plus retries).
	DefaultRetryAttempts = 6
	// DefaultRetryBaseDelay is the first backoff when the response carries no usable Retry-After;
	// it doubles on each further retry.
	DefaultRetryBaseDelay = 500 * time.Millisecond
	// DefaultRetryMaxTotalWait bounds the summed sleeps for one request. A single wait that would
	// push past it is not slept at all: the request fails at once with the reason.
	DefaultRetryMaxTotalWait = 60 * time.Second
)

// RetryTransport wraps Base and retries a request the server answered 429 (Too Many Requests) or
// 503 (Service Unavailable): both mean "not now", so the write was usually not performed (a server
// can answer 503 after a partial write; a retried create then fails per item, typically with 409,
// and a re-run skips it). The wait honours
// Retry-After (delta-seconds or an HTTP date), never shorter than the server asked, plus jitter so
// a batch does not return in lock-step; without the header it is exponential from BaseDelay with
// full jitter. Attempts, per-request total wait and the request context all bound it; when the
// budget is spent the call returns an error naming the status, the attempts and the wait, and
// never the response body (it can echo request data).
//
// A request with a body is retried only if it can be replayed (req.GetBody, which the standard
// http.NewRequest sets for bytes/strings bodies); otherwise the first 429/503 is returned as is.
type RetryTransport struct {
	Base         http.RoundTripper
	MaxAttempts  int           // 0 = DefaultRetryAttempts
	BaseDelay    time.Duration // 0 = DefaultRetryBaseDelay
	MaxTotalWait time.Duration // 0 = DefaultRetryMaxTotalWait

	// Sleep and Jitter are test seams. Sleep waits d or returns the context's error (nil = real
	// timer); Jitter returns a value in [0, n) (nil = crypto/rand).
	Sleep  func(ctx context.Context, d time.Duration) error
	Jitter func(n int64) int64
}

func (t RetryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	attempts := t.MaxAttempts
	if attempts <= 0 {
		attempts = DefaultRetryAttempts
	}
	baseDelay := t.BaseDelay
	if baseDelay <= 0 {
		baseDelay = DefaultRetryBaseDelay
	}
	budget := t.MaxTotalWait
	if budget <= 0 {
		budget = DefaultRetryMaxTotalWait
	}

	var waited time.Duration
	for attempt := 1; ; attempt++ {
		resp, err := base.RoundTrip(req)
		if err != nil || !retryableStatus(resp.StatusCode) {
			return resp, err
		}
		// Past this point resp is a 429/503 we may retry.
		if req.Body != nil && req.GetBody == nil {
			return resp, nil // not replayable: hand the status to the caller unchanged
		}
		retryAfter, hasHeader := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
		status := resp.StatusCode
		wait := t.backoff(attempt, baseDelay, retryAfter, hasHeader)
		giveUp := ""
		switch {
		case attempt >= attempts:
			giveUp = fmt.Sprintf("gave up after %d attempts", attempt)
		case waited+wait > budget:
			giveUp = fmt.Sprintf("gave up after %d attempts: the next wait (%s) would pass the %s retry budget", attempt, wait.Round(time.Millisecond), budget)
		}
		if giveUp != "" {
			drainClose(resp)
			return nil, fmt.Errorf("%s %s: HTTP %d %s (waited %s in total); the server is rate limiting or unavailable, retry later or lower the request rate",
				req.Method, req.URL.Redacted(), status, giveUp, waited.Round(time.Millisecond))
		}
		drainClose(resp)
		if err := t.sleep(req.Context(), wait); err != nil {
			return nil, fmt.Errorf("%s %s: HTTP %d, retry wait interrupted: %w", req.Method, req.URL.Redacted(), status, err)
		}
		waited += wait
		if req.GetBody != nil {
			body, err := req.GetBody()
			if err != nil {
				return nil, fmt.Errorf("%s %s: rewind request body for retry: %w", req.Method, req.URL.Redacted(), err)
			}
			req = req.Clone(req.Context())
			req.Body = body
		}
	}
}

func retryableStatus(code int) bool {
	return code == http.StatusTooManyRequests || code == http.StatusServiceUnavailable
}

// backoff returns how long to wait before retry number attempt (1-based). A Retry-After is a
// floor with up to 10% jitter added on top; without it, half of an exponentially growing ceiling
// plus jitter over the other half, so it always backs off yet never moves in lock-step.
func (t RetryTransport) backoff(attempt int, baseDelay, retryAfter time.Duration, hasHeader bool) time.Duration {
	if hasHeader {
		return retryAfter + time.Duration(t.jitter(int64(retryAfter/10)+1))
	}
	ceiling := baseDelay << (attempt - 1)
	return ceiling/2 + time.Duration(t.jitter(int64(ceiling/2)+1))
}

func (t RetryTransport) jitter(n int64) int64 {
	if n <= 0 {
		return 0
	}
	if t.Jitter != nil {
		return t.Jitter(n)
	}
	v, err := rand.Int(rand.Reader, big.NewInt(n))
	if err != nil {
		return 0
	}
	return v.Int64()
}

func (t RetryTransport) sleep(ctx context.Context, d time.Duration) error {
	if t.Sleep != nil {
		return t.Sleep(ctx, d)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	tm := time.NewTimer(d)
	defer tm.Stop()
	select {
	case <-tm.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// parseRetryAfter reads a Retry-After value: delta-seconds or an HTTP date. ok is false when the
// header is absent or unusable (the caller then falls back to exponential backoff). A date in the
// past is a zero wait.
func parseRetryAfter(v string, now time.Time) (d time.Duration, ok bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.ParseInt(v, 10, 64); err == nil {
		if secs < 0 || secs > int64(24*time.Hour/time.Second) {
			return 0, false
		}
		return time.Duration(secs) * time.Second, true
	}
	if at, err := http.ParseTime(v); err == nil {
		if d := at.Sub(now); d > 0 {
			return d, true
		}
		return 0, true
	}
	return 0, false
}

// drainClose releases a response we are not going to return, bounded so a hostile body cannot
// stall the retry.
func drainClose(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
}
