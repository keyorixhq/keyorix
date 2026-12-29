package faultops

import (
	"fmt"
	"strings"
	"testing"
)

// This file sorts after world_leak_test.go on purpose: the sweep builds about 1,500 worlds, and
// the retained-memory test must measure its own. The same cases used to run after every test,
// as seeds of FuzzCanaryLeakUnderFault.

// TestCanaryLeakEveryCallEveryKind is the full sweep the fuzz seeds used to be: every
// secret-touching op, every distinct storage call the op makes (a dry run finds them, so
// no input is generated past an op's last call), once per canaryLeakSeedKinds. It runs
// the same body as the fuzz target. Skipped under -short like the other security sweep.
func TestCanaryLeakEveryCallEveryKind(t *testing.T) {
	if testing.Short() {
		t.Skip("security sweep skipped under -short; the full run (CI legs, guard preflight) is the proof")
	}
	ops := secretTouchingOps()
	if len(ops) == 0 {
		t.Fatal("no secret-touching operations found in opCatalog — has the catalog's naming convention changed?")
	}
	logBuf := redirectLog(t)
	// One reusable world for every case (reset per case) instead of a fresh world per case.
	rw := buildReusableFaultWorld(t, nil)
	for i, op := range ops {
		// One subtest per op, so the dry-run world closes with it.
		t.Run(strings.ReplaceAll(op.Key, " ", "_"), func(t *testing.T) {
			n := len(cachedCallMethods(t, op))
			for lo := range min(n, maxCallsPerOp) {
				for _, k := range canaryLeakSeedKinds {
					t.Run(fmt.Sprintf("call%d/kind%d", lo, k), func(t *testing.T) {
						runCanaryLeakInput(t, rw, ops, logBuf, uint8(i), 0, uint8(lo), k)
					})
				}
			}
		})
	}
}
