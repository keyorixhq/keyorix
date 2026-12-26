package middleware

// resguard_authcache_heavy_test.go — pins the calibration shape of the authcache
// alloc budget: a legitimate op-program made mostly of the expensive op kinds
// (machine-token issue, fleet flush, per-user eviction, generation roll, folded
// read) must pass the committed budget. Alloc grows linearly with the number of
// heavy ops (~300 KB each), so a budget calibrated only on the cheap login/revoke
// seeds rejects a 35-op program of this shape although nothing is amplified.
//
// What this does NOT verify: that a storm is caught (TestResguardAuthcacheRedGreen
// does that); it only proves the benign heavy shape is inside the budget.

import (
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/resguard"
)

func TestResguardAuthcacheBudgetCoversHeavyPrograms(t *testing.T) {
	// The fuzz target runs with cheap password hashing; match it.
	prev := core.PasswordHashCost()
	core.SetBcryptCostForTesting(bcrypt.MinCost)
	t.Cleanup(func() { core.SetBcryptCostForTesting(prev) })

	budget, err := resguard.LoadBudget(authcacheBudgetPath)
	if err != nil {
		t.Fatalf("load budget: %v", err)
	}
	w := acBuildWorld(t)
	probe := resguard.New(t, resguard.Options{SampleEvery: 1})

	// Hand-built 35-op programs, each dominated by one expensive op kind.
	heavy := map[string][]byte{
		"flush-evict-mix": {0, 1, 2, 0xF3, 0xF2, 0xF3, 0xF2, 0xF3, 12, 12, 10, 10, 0xF1, 2, 0xF3, 0xF2, 0xF3, 0xF2, 12, 10, 0xF1, 0xF0, 2, 0xF3, 0xF3, 0xF2, 12, 12, 10, 0xF1, 2, 0xF3, 0xF2, 12, 10},
		"evict-only":      append([]byte{0, 1, 2}, repeatByte(0xF3, 32)...),
		"flush-only":      append([]byte{0, 1, 2}, repeatByte(0xF2, 32)...),
		"folded-only":     append([]byte{0, 1, 2}, repeatByte(12, 32)...),
	}
	for name, program := range heavy {
		t.Run(name, func(t *testing.T) {
			st := w.resetIteration(t)
			cost := probe.Measure(len(program), func() {
				for _, op := range program[:min(len(program), 48)] {
					acRunOp(t, w, st, op)
				}
			})
			budget.Check(t.Errorf, cost)
		})
	}
}

func repeatByte(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}
