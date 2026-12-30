package http

// revoke_oracle_budget_reset_test.go — the revocation oracle's world and each
// operation-law instance start with a full invalid-token budget.
//
// Fuzz worlds dial from httptest's fixed client address and share the
// process-wide failed-token limiter (middleware.globalTokenAuthFailureLimiter).
// Several targets present dead credentials on purpose, so a fuzz worker that
// ran enough inputs entered the next one with the address's budget spent.
// FuzzRevokeOracleSequence then read a live credential's 429 as "refused" and
// reported a revocation that did not happen; an operation law saw every op
// answer 429 on both sides and held without checking anything. newRVWorld and
// runLawInstance now empty the budgets, as newSVWorldFromConfig does
// (WALK-LIMITER-1). FuzzKeyorixOperationLawsPlanted spends the budget before
// every input (spendInvalidTokenBudget), so it is red when the reset in
// runLawInstance is removed.
//
// This claims nothing about production: the limiter's burst and refill are
// unchanged.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

// spentTokenSeq numbers the dead tokens spendInvalidTokenBudget presents.
var spentTokenSeq atomic.Uint64

func invalidTokenProbe(h http.Handler, token string) int {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/tokens", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

// spendInvalidTokenBudget presents distinct dead tokens until httptest's
// address is answered 429. A repeated dead token is negative-cached and only
// its first refusal is charged, hence the distinct tokens: distinct across calls
// too (spentTokenSeq), because a fuzz worker calls this once per input and a token
// cached by an earlier call is answered 401 from the cache without charging the
// budget, so the budget would never run out.
func spendInvalidTokenBudget(t testing.TB, h http.Handler) {
	t.Helper()
	for range 100 {
		// Unique across calls, not just within one: a fuzz worker calls this
		// before every input on one world, and a token an earlier call already
		// presented is still negative-cached (invalidTokenTTL, 10s), so it is
		// refused without being charged and the budget never runs out.
		code := invalidTokenProbe(h, fmt.Sprintf("not-a-credential-%d", spentTokenSeq.Add(1)))
		if code == http.StatusTooManyRequests {
			return
		}
		require.Equal(t, http.StatusUnauthorized, code, "a dead token is refused until the budget runs out")
	}
	t.Fatal("non-vacuity: the shared per-address budget never ran out")
}

func TestRVWorldStartsWithAFreshInvalidTokenBudget(t *testing.T) {
	spendInvalidTokenBudget(t, newRVWorld(t).router)

	second := newRVWorld(t)
	require.Equal(t, http.StatusUnauthorized, invalidTokenProbe(second.router, "not-a-credential-second-world"),
		"a new revocation world must not inherit the previous world's spent budget")
}

// A fuzz worker spends the budget once per input. Each call caches the dead tokens
// it presented (about burst+1 of them), and a cached token is answered 401 without
// charging the budget; with the same token names every call, the 100 names were all
// cached after about ten calls and the budget never ran out. Twenty calls cover it.
func TestSpendInvalidTokenBudgetWorksOnEveryCall(t *testing.T) {
	h := newRVWorld(t).router
	for range 20 {
		customMiddleware.ResetTokenAuthFailureLimiterForTest()
		spendInvalidTokenBudget(t, h)
	}
}
