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

// storeDownValidator is gatedValidator whose PAT lookup, once the gate opens,
// fails the way a store outage does (ErrAuthStorageUnavailable, the request's
// own context still live).
type storeDownValidator struct{ gatedValidator }

func (v storeDownValidator) ValidatePATToken(ctx context.Context, token string) (*models.User, []string, *core.PATRestriction, uint, error) {
	if _, _, _, _, err := v.gatedValidator.ValidatePATToken(ctx, token); ctx.Err() != nil {
		return nil, nil, nil, 0, err
	}
	return nil, nil, nil, 0, core.ErrAuthStorageUnavailable
}

// storeDownWave sends n simultaneous requests with token while the store is
// down, releases the lookup once all are in flight, and returns the store
// lookups made and the answers by status.
func storeDownWave(t *testing.T, token string, n int) (int32, map[int]int) {
	t.Helper()
	var lookups atomic.Int32
	codes := map[int]int{}
	synctest.Test(t, func(t *testing.T) {
		v := storeDownValidator{gatedValidator{countingValidator{lookups: &lookups}, make(chan struct{})}}
		handler := authenticationWithValidator(v, nil)(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
		var mu sync.Mutex
		var wg sync.WaitGroup
		for range n {
			wg.Go(func() {
				code := sendWith(context.Background(), handler, token)
				mu.Lock()
				codes[code]++
				mu.Unlock()
			})
		}
		synctest.Wait() // every request answered or blocked on the gated lookup
		close(v.gate)
		wg.Wait()
	})
	return lookups.Load(), codes
}

// AUTH-COALESCE-TAILS-1: during a store outage the leader's lookup fails with
// nothing cached. Its waiters must answer the same 503 after that one round,
// not lead up to maxTokenLookupWaits more lookups (each a full store timeout in
// production) before doing their own.
func TestHandleAuthRequest_SameTokenWaitersShareLeadersStoreOutage(t *testing.T) {
	const n = 3 * tokenAuthFailureBurst
	ResetTokenAuthFailureLimiterForTest()
	t.Cleanup(ResetTokenAuthFailureLimiterForTest)
	resetTokenCacheForTest(t)
	t.Cleanup(func() { resetTokenCacheForTest(t) })

	for wave := range 2 {
		lookups, codes := storeDownWave(t, "kx_pat_validtoken", n)
		assert.Equal(t, map[int]int{http.StatusServiceUnavailable: n}, codes,
			"wave %d: every request is answered the outage's 503, none 401 or 429", wave)
		assert.LessOrEqual(t, lookups, int32(2), "wave %d: store lookups during the outage", wave)
	}
	tokenCacheMu.Lock()
	_, cached := tokenCache[tokenKey("kx_pat_validtoken")]
	tokenCacheMu.Unlock()
	assert.False(t, cached, "an outage caches nothing for the token")
}

// perTokenGatedValidator is gatedValidator counting store lookups per token.
type perTokenGatedValidator struct {
	gatedValidator
	mu      *sync.Mutex
	byToken map[string]int
}

func (v perTokenGatedValidator) ValidatePATToken(ctx context.Context, token string) (*models.User, []string, *core.PATRestriction, uint, error) {
	v.mu.Lock()
	v.byToken[token]++
	v.mu.Unlock()
	return v.gatedValidator.ValidatePATToken(ctx, token)
}

// twoTokensEvictOne starts n requests for each of tokenA and tokenB (each a
// leader plus waiters), runs evictA once all are blocked, releases the lookups
// and returns the answers by status and the store lookups, per token.
func twoTokensEvictOne(t *testing.T, tokenA, tokenB string, n int, evictA func()) (map[string]map[int]int, map[string]int) {
	t.Helper()
	ResetTokenAuthFailureLimiterForTest()
	t.Cleanup(ResetTokenAuthFailureLimiterForTest)
	resetTokenCacheForTest(t)
	t.Cleanup(func() {
		resetTokenCacheForTest(t)
		// A clear inside the bubble is stamped with its fixed clock; left
		// behind, it would void every later bubble's write for these keys.
		tokenCacheMu.Lock()
		delete(clearedAt, tokenKey(tokenA))
		delete(clearedAt, tokenKey(tokenB))
		tokenCacheMu.Unlock()
	})

	var lookups atomic.Int32
	byToken := map[string]int{}
	codes := map[string]map[int]int{tokenA: {}, tokenB: {}}
	synctest.Test(t, func(t *testing.T) {
		// The gate is made inside the bubble: a goroutine blocked on a
		// channel from outside it never counts as durably blocked.
		v := perTokenGatedValidator{
			gatedValidator{countingValidator{lookups: &lookups}, make(chan struct{})},
			&sync.Mutex{}, byToken,
		}
		handler := authenticationWithValidator(v, nil)(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
		var mu sync.Mutex
		var wg sync.WaitGroup
		send := func(token string) {
			wg.Go(func() {
				code := sendWith(context.Background(), handler, token)
				mu.Lock()
				codes[token][code]++
				mu.Unlock()
			})
		}
		send(tokenA)
		send(tokenB)
		synctest.Wait() // both leaders hold their lookups
		for range n - 1 {
			send(tokenA)
			send(tokenB)
		}
		synctest.Wait() // every waiter is waiting on its token's lookup
		evictA()
		synctest.Wait()
		close(v.gate)
		wg.Wait()
	})
	return codes, byToken
}

// AUTH-COALESCE-TAILS-1: an eviction of one token (logout, revoke, clear) wakes
// only that token's waiters. Before, it woke every lookup in flight, so a client
// logging in and out in a loop made every other token's waiters lead lookups of
// their own. The evicted token's waiters still never serve the leader's
// pre-eviction read (INV-MW-same-token-lookup-coalesced).
func TestHandleAuthRequest_SingleTokenEvictionWakesOnlyThatToken(t *testing.T) {
	const n = 3 * tokenAuthFailureBurst
	const tokenA, tokenB = "kx_pat_validtoken", "kx_pat_scopedtoken"

	t.Run("revoke", func(t *testing.T) {
		codes, lookups := twoTokensEvictOne(t, tokenA, tokenB, n,
			func() { InvalidateTokenCacheByHash(tokenKey(tokenA)) })
		assert.Equal(t, 1, lookups[tokenB], "token B's waiters keep waiting on B's one lookup")
		assert.Equal(t, map[int]int{http.StatusOK: n}, codes[tokenB])
		assert.Equal(t, map[int]int{http.StatusOK: 1, http.StatusUnauthorized: n - 1}, codes[tokenA],
			"A's leader is served from its own read, as on main; every A waiter sees the revoke")
		assert.Equal(t, 1, lookups[tokenA])
	})
	t.Run("clear", func(t *testing.T) {
		codes, lookups := twoTokensEvictOne(t, tokenA, tokenB, n,
			func() { ClearTokenCacheIfCached(tokenKey(tokenA)) })
		assert.Equal(t, 1, lookups[tokenB], "token B's waiters keep waiting on B's one lookup")
		assert.Equal(t, map[int]int{http.StatusOK: n}, codes[tokenB])
		// The bubble's clock does not move, so every fresh lookup of A ties the
		// clear and is not cached either (a tie counts as cleared): A's waiters
		// each look A up, and some of those overlapping lookups can be refused
		// 429 by the budget. Outside a bubble one fresh lookup serves them.
		// What holds either way: they do not take the leader's pre-clear read,
		// and a valid token is never answered 401.
		assert.Zero(t, codes[tokenA][http.StatusUnauthorized])
		assert.Equal(t, n, codes[tokenA][http.StatusOK]+codes[tokenA][http.StatusTooManyRequests])
		assert.GreaterOrEqual(t, lookups[tokenA], 2,
			"A's waiters do not take the pre-clear read: they look the token up again")
	})
}
