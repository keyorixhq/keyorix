package middleware

// auth_failure_budget_prelookup_test.go -- AUTH-BUDGET-EXACT-1 (F2): the
// per-address failed-token budget must save the store lookup, not only the
// answer. Before, recordTokenAuthFailure ran AFTER validateToken, so an address
// that had spent its budget still cost one database lookup per request and
// only the response changed to 429 (report section 4.6, probe 1).

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// countingValidator counts session-token store lookups.
type countingValidator struct {
	fakeValidator
	lookups *atomic.Int32
}

func (v countingValidator) ValidateSessionToken(ctx context.Context, token string) (*models.User, []string, error) {
	v.lookups.Add(1)
	return v.fakeValidator.ValidateSessionToken(ctx, token)
}

func (v countingValidator) ValidatePATToken(ctx context.Context, token string) (*models.User, []string, *core.PATRestriction, uint, error) {
	v.lookups.Add(1)
	return v.fakeValidator.ValidatePATToken(ctx, token)
}

// refillBound is how many lookups a spent address may still buy in elapsed:
// one per refilled token (1/s), plus one for the token being refilled.
func refillBound(elapsed time.Duration) int32 { return int32(elapsed/time.Second) + 1 }

func TestHandleAuthRequest_SpentFailureBudgetSkipsStoreLookup(t *testing.T) {
	ResetTokenAuthFailureLimiterForTest()
	t.Cleanup(ResetTokenAuthFailureLimiterForTest)
	// A second run (-count>1) must not hit the first run's cache entries.
	resetTokenCacheForTest(t)

	var lookups atomic.Int32
	handler := authenticationWithValidator(countingValidator{lookups: &lookups}, nil)(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	var seq atomic.Int32
	send := func(token, remote string) int {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if token == "" {
			token = fmt.Sprintf("wrong-%d", seq.Add(1)) // fresh: never negative-cached
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.RemoteAddr = remote
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr.Code
	}
	const attacker = "198.51.100.77:4000"
	start := time.Now()

	// Sequential: the budget of 10 is spent by 10 lookups; 20 more cost
	// (almost) none.
	for i := range 30 {
		code := send("", attacker)
		if i < tokenAuthFailureBurst {
			require.Equal(t, http.StatusUnauthorized, code, "request %d", i)
		}
	}
	require.LessOrEqual(t, lookups.Load(), int32(tokenAuthFailureBurst)+refillBound(time.Since(start)),
		"a spent address must not cost a store lookup per request")

	// Concurrent: 500 requests, 64 at a time.
	var wg sync.WaitGroup
	sem := make(chan struct{}, 64)
	var refused atomic.Int32
	for range 500 {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			if send("", attacker) == http.StatusTooManyRequests {
				refused.Add(1)
			}
		})
	}
	wg.Wait()
	elapsed := time.Since(start)
	assert.GreaterOrEqual(t, refused.Load(), int32(500)-refillBound(elapsed))
	assert.LessOrEqual(t, lookups.Load(), int32(tokenAuthFailureBurst)+refillBound(elapsed),
		"530 requests from a spent address cost %d store lookups in %s", lookups.Load(), elapsed)

	// A different address is unaffected.
	assert.Equal(t, http.StatusUnauthorized, send("", "198.51.100.40:1"))

	// The stated cost for a client behind the same address: an uncached valid
	// token is looked up once a refilled token is free (at most a second), and
	// the lookup hands its token back.
	time.Sleep(1100 * time.Millisecond)
	before := lookups.Load()
	assert.NotEqual(t, http.StatusTooManyRequests, send("kx_pat_validtoken", attacker))
	assert.Equal(t, before+1, lookups.Load())
}
