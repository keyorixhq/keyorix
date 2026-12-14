package keyorix

import (
	"context"
	"crypto/rand"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/log"
)

// The per-principal rate limit answers 429 once a credential's budget is spent. The
// client waits and retries its GET (an idempotent read) instead of failing the reconcile.
// The same helper is duplicated in internal/k8ssync/backoff.go (this module cannot
// import the root module's internal package); keep the two in step.
const (
	backoffMaxAttempts = 5                      // total tries per request, the first included
	backoffMaxWait     = 30 * time.Second       // cap on one wait, Retry-After or computed
	backoffMinWait     = 100 * time.Millisecond // floor, so Retry-After: 0 is not a hot loop
	backoffBaseWait    = 500 * time.Millisecond // first computed wait when Retry-After is absent or unusable
)

// retryAfterWait is the wait a 429 asks for: Retry-After as whole seconds or an HTTP
// date. ok is false when the header is absent, malformed or negative.
func retryAfterWait(h http.Header, now time.Time) (time.Duration, bool) {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.ParseUint(v, 10, 32); err == nil {
		return time.Duration(secs) * time.Second, true
	}
	if at, err := http.ParseTime(v); err == nil {
		return max(at.Sub(now), 0), true
	}
	return 0, false
}

// backoffWait is the wait before retry number attempt (1 for the first retry): the
// server's Retry-After when usable, else exponential from backoffBaseWait; plus up to
// 25% jitter, floored at backoffMinWait and capped at backoffMaxWait.
func backoffWait(h http.Header, attempt int, now time.Time) time.Duration {
	w, ok := retryAfterWait(h, now)
	if !ok {
		w = backoffBaseWait << min(attempt-1, 10)
	}
	w += jitter(w / 4)
	return min(max(w, backoffMinWait), backoffMaxWait)
}

// jitter is a uniform duration in [0, limit]. It reads crypto/rand so no weak-RNG finding
// is raised; the value only spreads retries, it is not a secret.
func jitter(limit time.Duration) time.Duration {
	if limit <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(limit)+1))
	if err != nil {
		return 0
	}
	return time.Duration(n.Int64())
}

// sleepCtx waits d or until ctx is done, whichever is first, and returns ctx's error
// in the second case.
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// idempotentMethod reports whether re-sending a request with this method cannot
// double-apply: only reads are retried, never a POST or other write.
func idempotentMethod(m string) bool { return m == http.MethodGet || m == http.MethodHead }

// doWithBackoff sends req, and again after each 429 (at most backoffMaxAttempts tries
// in all, one wait capped at backoffMaxWait). Only for idempotent requests without a
// body (it re-sends a clone of req). Any other outcome, and the final 429, is returned
// to the caller unchanged. The wait ends when ctx does (ctx.Err() is returned). sleep
// is the wait itself; nil means sleepCtx, tests pass their own to skip or record it.
func doWithBackoff(ctx context.Context, hc *http.Client, req *http.Request, sleep func(context.Context, time.Duration) error) (*http.Response, error) {
	if sleep == nil {
		sleep = sleepCtx
	}
	for attempt := 1; ; attempt++ {
		resp, err := hc.Do(req.Clone(ctx))
		if err != nil || resp.StatusCode != http.StatusTooManyRequests || attempt >= backoffMaxAttempts || !idempotentMethod(req.Method) {
			return resp, err
		}
		wait := backoffWait(resp.Header, attempt, time.Now())
		drainAndClose(resp)
		log.FromContext(ctx).V(1).Info("keyorix rate limited the request (HTTP 429); retrying", "attempt", attempt, "of", backoffMaxAttempts, "wait", wait.String())
		if err := sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
}
