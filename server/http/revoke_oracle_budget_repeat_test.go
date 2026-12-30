package http

// revoke_oracle_budget_repeat_test.go — FUZZ-HARNESS-OPLAWS-1.
//
// FuzzKeyorixOperationLawsPlanted spends the invalid-token budget before every
// input, and a fuzz worker runs many inputs in one process. The negative token
// cache outlives the budget reset, so the probe must not reuse dead tokens:
// with a fixed list the ninth input of a worker found them all cached, charged
// nothing and failed "the shared per-address budget never ran out". This drives
// the state the fuzzer reaches after a few inputs, without waiting for it. It is
// red when spendInvalidTokenBudget presents the same tokens on every call.
//
// This claims nothing about production: burst, refill and the cache are unchanged.

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSpendInvalidTokenBudgetRepeatsWithinOneProcess(t *testing.T) {
	w := newRVWorld(t)
	// Far more calls than a fixed 100-token list can serve (about 11 tokens are
	// spent per call), all inside the 10 s negative-cache window.
	for range 30 {
		resetTokenAuthFailureBudgets()
		spendInvalidTokenBudget(t, w.router)
	}
	// A reset after the last spend gives the address its budget back.
	resetTokenAuthFailureBudgets()
	require.Equal(t, http.StatusUnauthorized, invalidTokenProbe(w.router, "not-a-credential-after-repeat-run"))
}
