package faultops

import (
	"fmt"
	"testing"
)

// sweepOpsNoPartialCommit runs every given opCatalog key through the fuzzer's own
// iteration body and oracles, exhaustively over what the op calls in storage: one
// unfaulted probe learns which storage methods Execute touches and how often, then
// each (method, call 1..min(count,5), fault kind) is injected. The oracles fail a
// run that leaves a partial commit (an effect without its audit row, a half-applied
// change) or reports an error that hides a committed write. It fails if no input
// fires, so a probe that learned nothing cannot pass silently.
//
// Used by the FAULTOPS-COVERAGE-1 families (ops_*_test.go files named in each test).
func sweepOpsNoPartialCommit(t *testing.T, keys ...string) {
	t.Helper()
	if testing.Short() {
		t.Skip("exhaustive sweep; run without -short")
	}
	ref, w := buildMFAResetSweepWorlds(t)
	for _, key := range keys {
		inputs := mfaResetSweepInputs(t, w, key)
		fired := 0
		for _, data := range inputs {
			t.Run(fmt.Sprintf("%s/%x", key, data), func(t *testing.T) {
				runOneFuzzIterationWithWorlds(t, data, ref, w, func(oracleInput) { fired++ })
			})
		}
		if fired == 0 {
			t.Fatalf("op %q: none of the %d probed inputs fired a fault, the sweep checks nothing", key, len(inputs))
		}
		t.Logf("SWEEP %s: %d of %d probed inputs fired a fault and were checked by the oracles", key, fired, len(inputs))
	}
}
