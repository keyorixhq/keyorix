package rotation

import (
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

// TestRotationCallTimeoutIgnoresFaultedPrograms pins the deadline policy of the rotation
// hostile fuzz targets: the long deadlines exist for allocation findings, which need the
// whole oversized body, so a program with a wire fault (the body never arrives whole) keeps
// the default deadline and cannot stall a fuzz worker for two minutes.
func TestRotationCallTimeoutIgnoresFaultedPrograms(t *testing.T) {
	oversized := []hostile.Op{{Code: 7}} // Code%15 == 7: oversized list / object

	if got := rotationCallTimeout(hostile.Program{Ops: oversized}); got != 120*time.Second {
		t.Fatalf("oversized list without a fault: timeout %s, want 120s", got)
	}
	if got := rotationCallTimeout(hostile.Program{Enc: 2}); got != 30*time.Second {
		t.Fatalf("gzip bomb without a fault: timeout %s, want 30s", got)
	}
	for fault := 1; fault <= 9; fault++ { // every entry of the harness fault table
		for _, p := range []hostile.Program{
			{Fault: fault, Ops: oversized},
			{Fault: fault, Enc: 2},
		} {
			if got := rotationCallTimeout(p); got != 0 {
				t.Errorf("faulted program %s: timeout %s, want the harness default (0)", p, got)
			}
		}
	}
}
