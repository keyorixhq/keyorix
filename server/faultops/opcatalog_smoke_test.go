package faultops

import (
	"context"
	"testing"
)

// TestOpCatalog_SucceedsWithNoFaultArmed is the green control every opCatalog
// entry must pass before it can be trusted as a fuzz operation: driven against a
// fresh (reset) fault-free world, it must actually succeed. An operation that can't
// even complete cleanly would make every fuzz finding involving it uninterpretable.
func TestOpCatalog_SucceedsWithNoFaultArmed(t *testing.T) {
	if testing.Short() {
		t.Skip("security sweep skipped under -short; the full run (CI legs, guard preflight) is the proof")
	}
	// One reusable world, reset before each op, instead of a fresh schema migration
	// and key derivation per op; TestWorldReuseSoundness proves a reset world is
	// observably a fresh one.
	w := buildReusableFaultWorld(t, nil)
	for _, op := range opCatalog {
		t.Run(op.Key, func(t *testing.T) {
			w.resetForReuse(t, nil)
			res, err := runOp(context.Background(), w, op)
			if err != nil {
				t.Fatalf("op returned an error with no fault armed: %v", err)
			}
			if !res.Success {
				t.Fatalf("op reported failure with no fault armed: %s", res.Detail)
			}
		})
	}
}
