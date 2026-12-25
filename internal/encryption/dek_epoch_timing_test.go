package encryption

import (
	"testing"
	"time"
)

// The production fence timing, read before the package's test init() shortens
// it: package-level variables are initialised before any init function runs.
var (
	prodDEKEpochMaxStaleness = dekEpochMaxStaleness
	prodDEKEpochFenceWait    = dekEpochFenceWait
)

// dekEpochTimingProblem says why a fence wait does not cover the staleness
// bound ("" when it does): a replica that confirmed the epoch just before the
// fence committed keeps encrypting for up to the staleness bound, so a rotation
// that waits no longer sweeps while that replica can still write under the old
// DEK (INV-ENCRYPTION-dek-epoch-cross-replica).
func dekEpochTimingProblem(staleness, wait time.Duration) string {
	if wait <= staleness {
		return "dekEpochFenceWait " + wait.String() + " does not exceed dekEpochMaxStaleness " + staleness.String()
	}
	return ""
}

// TestDEKEpochTiming_FenceWaitExceedsStaleness: the production values, and the
// shortened ones the package's tests run with, keep the fence wait above the
// staleness bound. The calibration pair shows the check fails on equal and on
// inverted values.
func TestDEKEpochTiming_FenceWaitExceedsStaleness(t *testing.T) {
	if why := dekEpochTimingProblem(prodDEKEpochMaxStaleness, prodDEKEpochFenceWait); why != "" {
		t.Errorf("production timing: %s", why)
	}
	if why := dekEpochTimingProblem(dekEpochMaxStaleness, dekEpochFenceWait); why != "" {
		t.Errorf("test timing (init): %s", why)
	}
	for _, bad := range [][2]time.Duration{{5 * time.Second, 5 * time.Second}, {10 * time.Second, 5 * time.Second}} {
		if dekEpochTimingProblem(bad[0], bad[1]) == "" {
			t.Errorf("calibration: staleness %v, fence wait %v passed", bad[0], bad[1])
		}
	}
}
