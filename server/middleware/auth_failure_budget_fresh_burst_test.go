package middleware

// auth_failure_budget_fresh_burst_test.go -- AUTH-BUDGET-EXACT-1 (F2),
// REVIEW-6150-DEEP-1 M1: the failed-token budget must bound a simultaneous
// burst from an address that has NOT spent it yet. Before, Admit reserved
// nothing until the address was spent, so 500 wrong tokens sent at once from a
// fresh address cost 500 store lookups (budget 10), repeatable after each
// ~10 s refill.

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
)

// slowCountingValidator is countingValidator with a lookup that takes a
// while, so a burst is really in flight at once.
type slowCountingValidator struct{ countingValidator }

func (v slowCountingValidator) ValidateSessionToken(ctx context.Context, token string) (*models.User, []string, error) {
	time.Sleep(20 * time.Millisecond)
	return v.countingValidator.ValidateSessionToken(ctx, token)
}

func (v slowCountingValidator) ValidatePATToken(ctx context.Context, token string) (*models.User, []string, *core.PATRestriction, uint, error) {
	time.Sleep(20 * time.Millisecond)
	return v.countingValidator.ValidatePATToken(ctx, token)
}

func TestHandleAuthRequest_FreshAddressConcurrentBurstBoundedLookups(t *testing.T) {
	ResetTokenAuthFailureLimiterForTest()
	t.Cleanup(ResetTokenAuthFailureLimiterForTest)
	// A second run (-count>1) must not hit the first run's cache entries.
	resetTokenCacheForTest(t)

	var lookups atomic.Int32
	handler := authenticationWithValidator(slowCountingValidator{countingValidator{lookups: &lookups}}, nil)(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	const attacker = "198.51.100.78:4000"
	start := time.Now()

	var wg sync.WaitGroup
	var refused atomic.Int32
	for i := range 500 {
		wg.Go(func() {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Authorization", fmt.Sprintf("Bearer wrong-fresh-%d", i))
			req.RemoteAddr = attacker
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code == http.StatusTooManyRequests {
				refused.Add(1)
			}
		})
	}
	wg.Wait()
	elapsed := time.Since(start)
	assert.LessOrEqual(t, lookups.Load(), int32(tokenAuthFailureBurst)+refillBound(elapsed),
		"500 simultaneous wrong tokens from a fresh address cost %d store lookups in %s", lookups.Load(), elapsed)
	assert.GreaterOrEqual(t, refused.Load(), int32(500-tokenAuthFailureBurst)-refillBound(elapsed))
}
