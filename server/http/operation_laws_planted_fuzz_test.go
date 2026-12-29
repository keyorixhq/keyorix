package http

// Red proof for FuzzKeyorixOperationLaws: violations planted in the adapter
// (test code only, no production change) must be found by the law runner.

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/laws"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/reachcheck"
	"github.com/keyorixhq/keyorix/internal/i18n"
)

// FuzzKeyorixOperationLawsPlanted is the red proof: three violations planted in
// the adapter (a retried request applied as a new one, a rotation that drops the
// prior version, a revoke that leaves a residual grant) must each be found by
// the runner with a short failing sequence, while the same instance on the
// unplanted system passes. The fuzzed byte only picks the plant; the programs
// are fixed so that the assertion cannot false-fail under mutation.
func FuzzKeyorixOperationLawsPlanted(f *testing.F) {
	w := buildAPIFuzzWorldSQLite(f)
	f.Cleanup(i18n.ResetForTesting)
	reachcheck.Declare("operation-laws-planted",
		"planted.retry-found", "planted.rotation-found", "planted.revoke-found")
	for i := range 3 {
		f.Add(byte(i))
	}
	noise := []laws.Op{op(lawGrant, 0, 0), op(lawRead, 2, 1), op(lawGrant, 2, 1), op(lawCreate, 3, 2)}

	f.Fuzz(func(t *testing.T, sel byte) {
		type plant struct {
			name   string
			bug    lawBug
			law    string
			p      laws.Params
			base   []laws.Op
			tail   []laws.Op
			maxLen int
			state  string
		}
		plants := []plant{
			{"retry", lawBugNonIdempotentRetry, "update-same-value-idempotent", laws.Params{A: 0, B: 2},
				append(append([]laws.Op{}, noise...), op(lawCreate, 0, 1)), noise[:1], 3, "planted.retry-found"},
			{"rotation", lawBugRotateDropsOldVersion, "rotate-keeps-prior-version", laws.Params{A: 1, B: 3},
				append(append([]laws.Op{}, noise...), op(lawCreate, 1, 0)), nil, 2, "planted.rotation-found"},
			{"revoke", lawBugRevokeLeavesResidual, "grant-revoke-cancel", laws.Params{A: 1, B: 0},
				append(append([]laws.Op{}, noise[1:]...), op(lawRead, 1, 2)), noise[:1], 2, "planted.revoke-found"},
		}
		pl := plants[int(sel)%len(plants)]
		idx := lawIndex(pl.law)
		// Start where a long fuzz worker would: httptest's address has no budget
		// left. runLawInstance must restore it, or both sides answer 429 and the
		// plant goes unseen.
		spendInvalidTokenBudget(t, w.router)

		if fail, applied := runLawInstance(t, w, lawBugNone, idx, pl.p, pl.base, pl.tail); fail != nil || !applied {
			t.Fatalf("green control failed for %s (applied=%v): %v", pl.name, applied, fail)
		}
		fail, applied := runLawInstance(t, w, pl.bug, idx, pl.p, pl.base, pl.tail)
		if !applied || fail == nil {
			t.Fatalf("planted %s violation NOT found by law %q", pl.name, pl.law)
		}
		if fail.Unstable {
			t.Fatalf("planted %s violation reported as unstable: %s", pl.name, fail)
		}
		if fail.Len() > pl.maxLen {
			t.Fatalf("planted %s violation found but not shrunk (len %d > %d):\n%s", pl.name, fail.Len(), pl.maxLen, fail)
		}
		t.Logf("planted %s violation found; shortest sequence:\n%s", pl.name, fail)
		reachcheck.Reached(pl.state)
	})
}
