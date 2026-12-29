package http

// A fuzz worker calls spendInvalidTokenBudget once per input, in one process,
// and runLawInstance empties the address's budget between inputs. The dead
// tokens the helper presents are negative-cached for the cache TTL, so once the
// same token strings had been used by enough earlier inputs, every probe was
// answered 401 from the cache without charging the budget and the helper
// reported a budget that "never ran out" (FuzzKeyorixOperationLawsPlanted,
// fuzz-changed on #6270).

import "testing"

func TestSpendInvalidTokenBudgetWorksOnEveryCall(t *testing.T) {
	w := newRVWorld(t)
	// Each call caches the ~10 tokens it needed; 30 calls is well past the 100
	// tokens one call may use.
	for range 30 {
		resetTokenAuthFailureBudgets()
		spendInvalidTokenBudget(t, w.router)
	}
}
