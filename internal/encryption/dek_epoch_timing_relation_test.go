package encryption

// dek_epoch_timing_relation_test.go — INFOSEC-VERIFY-1 item 7 (C11): the fence
// wait must exceed the staleness bound, on the production values.

import (
	"testing"
	"time"
)

// The production values, captured when the package initialises: tests shorten
// dekEpochFenceWait and dekEpochMaxStaleness (they are vars), but package-level
// variable initialisers run before any test body, so these still hold the
// literals from dek_epoch.go.
var prodDEKEpochFenceWait, prodDEKEpochMaxStaleness = dekEpochFenceWait, dekEpochMaxStaleness

// checkDEKEpochFenceRelation is the relation dek_epoch.go documents: a replica
// that last confirmed the epoch just before the fence committed keeps
// encrypting for up to maxStaleness, so the rotation must wait strictly longer
// than that before it sweeps.
func checkDEKEpochFenceRelation(fenceWait, maxStaleness time.Duration) string {
	if fenceWait <= maxStaleness {
		return "dekEpochFenceWait (" + fenceWait.String() + ") must be > dekEpochMaxStaleness (" + maxStaleness.String() +
			"): a replica that confirmed the epoch just before the fence can keep encrypting under the old DEK for that long, past the wait"
	}
	return ""
}

func TestDEKEpochTiming_FenceWaitExceedsStalenessBound(t *testing.T) {
	if msg := checkDEKEpochFenceRelation(prodDEKEpochFenceWait, prodDEKEpochMaxStaleness); msg != "" {
		t.Fatal(msg)
	}
}

// The check is red on a violated relation (a guard nobody watched fail is not a
// guard): equal and smaller values both fail, a larger fence wait passes.
func TestDEKEpochTiming_RelationCheckRejectsViolations(t *testing.T) {
	for _, c := range []struct {
		name         string
		fence, stale time.Duration
		wantFail     bool
	}{
		{"fence smaller", 3 * time.Second, 5 * time.Second, true},
		{"fence equal", 5 * time.Second, 5 * time.Second, true},
		{"fence larger", 10 * time.Second, 5 * time.Second, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := checkDEKEpochFenceRelation(c.fence, c.stale) != ""; got != c.wantFail {
				t.Fatalf("checkDEKEpochFenceRelation(%v, %v) failed=%v, want %v", c.fence, c.stale, got, c.wantFail)
			}
		})
	}
}
