package middleware

// auth_lookup_coalesce_test.go -- AUTH-LOOKUP-COALESCE-1 (BENCH-429-1): more
// than tokenAuthFailureBurst simultaneous requests with ONE token whose cache
// entry is missing (expired every validTokenTTL) must not be answered 429 "too
// many invalid token attempts". Before, each miss reserved a unit of the
// per-address failed-token budget, so 30 requests with a valid token got 10
// lookups and 20 refusals (the pre-pilot benchmark's 429s at 200 clients).
//
// synctest.Wait returns once every request is either finished or blocked (in the
// gated lookup or waiting on it), so no wall-clock timing decides the outcome.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
)

// gatedValidator is countingValidator with a PAT lookup that blocks until gate
// is closed, so every request of a burst is in flight before any lookup ends.
type gatedValidator struct {
	countingValidator
	gate chan struct{}
}

func (v gatedValidator) ValidatePATToken(ctx context.Context, token string) (*models.User, []string, *core.PATRestriction, uint, error) {
	select {
	case <-v.gate:
	case <-ctx.Done(): // the client went away mid-lookup: no store answer
		return nil, nil, nil, 0, ctx.Err()
	}
	return v.countingValidator.ValidatePATToken(ctx, token)
}

// sameTokenBurst sends n simultaneous requests with token from one address,
// releases the lookup once all are in flight, and returns the store lookups
// made and the answers by status.
func sameTokenBurst(t *testing.T, token string, n int) (int32, map[int]int) {
	t.Helper()
	ResetTokenAuthFailureLimiterForTest()
	t.Cleanup(ResetTokenAuthFailureLimiterForTest)
	resetTokenCacheForTest(t)
	t.Cleanup(func() { resetTokenCacheForTest(t) })

	var lookups atomic.Int32
	codes := map[int]int{}
	synctest.Test(t, func(t *testing.T) {
		v := gatedValidator{countingValidator{lookups: &lookups}, make(chan struct{})}
		handler := authenticationWithValidator(v, nil)(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
		var mu sync.Mutex
		var wg sync.WaitGroup
		for range n {
			wg.Go(func() {
				req := httptest.NewRequest(http.MethodGet, "/", nil)
				req.Header.Set("Authorization", "Bearer "+token)
				req.RemoteAddr = "192.0.2.80:4000"
				rr := httptest.NewRecorder()
				handler.ServeHTTP(rr, req)
				mu.Lock()
				codes[rr.Code]++
				mu.Unlock()
			})
		}
		synctest.Wait() // every request answered or blocked on the gated lookup
		close(v.gate)
		wg.Wait()
	})
	return lookups.Load(), codes
}

func TestHandleAuthRequest_SameValidTokenBurstIsNotRateLimited(t *testing.T) {
	const n = 3 * tokenAuthFailureBurst
	lookups, codes := sameTokenBurst(t, "kx_pat_validtoken", n)
	assert.Equal(t, map[int]int{http.StatusOK: n}, codes,
		"%d simultaneous requests with one valid uncached token from one address", n)
	assert.Equal(t, int32(1), lookups, "one store lookup serves the whole burst")
}

// The same wrong token sent many times at once is one guess: one lookup, one
// unit of the budget, and the negative cache answers the rest 401. Distinct
// wrong tokens stay bounded by the budget
// (TestHandleAuthRequest_FreshAddressConcurrentBurstBoundedLookups).
func TestHandleAuthRequest_SameWrongTokenBurstCostsOneLookup(t *testing.T) {
	const n = 3 * tokenAuthFailureBurst
	lookups, codes := sameTokenBurst(t, "kx_pat_wrongtoken", n)
	assert.Equal(t, map[int]int{http.StatusUnauthorized: n}, codes)
	assert.Equal(t, int32(1), lookups)
}

// sendWith answers one request with token from the burst's address under ctx.
func sendWith(ctx context.Context, handler http.Handler, token string) int {
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.RemoteAddr = "192.0.2.80:4000"
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	return rr.Code
}

// leaderThenWaiters starts one request (the leader of the token's lookup) under
// leaderCtx, then n-1 more that wait on it, and calls between once all of them
// are blocked; it releases the lookup afterwards and returns the leader's
// answer, the waiters' answers by status and the store lookups made.
func leaderThenWaiters(t *testing.T, token string, n int, leaderCtx context.Context, between func()) (int, map[int]int, int32) {
	t.Helper()
	ResetTokenAuthFailureLimiterForTest()
	t.Cleanup(ResetTokenAuthFailureLimiterForTest)
	resetTokenCacheForTest(t)
	t.Cleanup(func() { resetTokenCacheForTest(t) })

	var lookups atomic.Int32
	var leaderCode int
	codes := map[int]int{}
	synctest.Test(t, func(t *testing.T) {
		v := gatedValidator{countingValidator{lookups: &lookups}, make(chan struct{})}
		handler := authenticationWithValidator(v, nil)(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
		var wg sync.WaitGroup
		wg.Go(func() { leaderCode = sendWith(leaderCtx, handler, token) })
		synctest.Wait() // the leader holds the lookup
		var mu sync.Mutex
		for range n - 1 {
			wg.Go(func() {
				code := sendWith(context.Background(), handler, token)
				mu.Lock()
				codes[code]++
				mu.Unlock()
			})
		}
		synctest.Wait() // every waiter is waiting on the leader's lookup
		between()
		synctest.Wait()
		close(v.gate)
		wg.Wait()
	})
	return leaderCode, codes, lookups.Load()
}

// A leader whose client goes away mid-lookup caches nothing. Its waiters must
// not all fall through to the budget at once (10 admitted, the rest 429 again,
// the original storm): one of them leads a fresh lookup and the rest wait on it.
func TestHandleAuthRequest_SameTokenWaitersCoalesceAgainAfterLeaderFails(t *testing.T) {
	const n = 3 * tokenAuthFailureBurst
	leaderCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	leaderCode, codes, lookups := leaderThenWaiters(t, "kx_pat_validtoken", n, leaderCtx, cancel)
	assert.Equal(t, http.StatusServiceUnavailable, leaderCode, "the cancelled leader's own answer is transient")
	assert.Equal(t, map[int]int{http.StatusOK: n - 1}, codes,
		"waiters of a failed lookup with a valid token from one address")
	assert.Equal(t, int32(1), lookups, "one fresh lookup serves every waiter")
}

// A revoke that lands while the lookup is in flight leaves a tombstone and
// wakes the waiters: none of them is served from the leader's pre-revoke read.
func TestHandleAuthRequest_SameTokenWaitersDeniedAfterRevokeDuringLookup(t *testing.T) {
	const n = 3 * tokenAuthFailureBurst
	const token = "kx_pat_validtoken"
	leaderCode, codes, lookups := leaderThenWaiters(t, token, n, context.Background(),
		func() { InvalidateTokenCacheByHash(tokenKey(token)) })
	assert.Equal(t, http.StatusOK, leaderCode, "the leader is served from its own read, as on main")
	assert.Equal(t, map[int]int{http.StatusUnauthorized: n - 1}, codes, "every waiter sees the revoke")
	assert.Equal(t, int32(1), lookups)
}
