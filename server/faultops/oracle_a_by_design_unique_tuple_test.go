package faultops

import (
	"fmt"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// TestOracleAByDesign_OneRowPerTuple fails when two oracleAByDesignErrors rows
// name the same (op, method, nth, kind) under different registered names.
//
// The registry only rejects a repeated NAME, and the first matching row wins in
// oracleAErrorByDesign, so a second row for a covered tuple is never consulted:
// its designComment, provingTest and why are a second reviewed justification
// that nothing reads. TestOracleAByDesign_RowsAreLoadBearing cannot see it
// either, because withoutByDesignRow removes every row with the tuple, so each
// copy looks load-bearing (PR #6115 review: nine invitation_accept tuples were
// registered twice). Keep one row per tuple; repoint or merge its citations.
func TestOracleAByDesign_OneRowPerTuple(t *testing.T) {
	g := guardrules.Rollout(t)
	seen := make(map[string]int, len(oracleAByDesignErrors))
	for i, e := range oracleAByDesignErrors {
		key := fmt.Sprintf("%s/%s#%d/%s", e.op, e.method, e.nth, e.kind)
		if j, dup := seen[key]; dup {
			g.Errorf("oracleAByDesignErrors: %s is covered by two rows (sorted positions %d and %d, provingTest %q and %q); "+
				"only the first is ever consulted. Keep one row per tuple", key, j, i,
				oracleAByDesignErrors[j].provingTest, e.provingTest)
			continue
		}
		seen[key] = i
	}
}
