//go:build synctestplanted

package k8ssync

import (
	"context"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/testutil/synctestfuzz"
)

// Planted-defect check for FuzzDoWithBackoffSchedule (SYNCTEST-HARNESS-1,
// docs/fuzzing/synctest-preregistration.md), beyond the three pre-registered
// defects: a wait one tick short of what doWithBackoff chose (a sleep that
// returns 1ns early) must be caught by the gap oracle from the seeds alone,
// and the same seeds must pass with the real sleepCtx (the known-good
// control; the fuzz target itself is never run here).
// Run with: go test -tags synctestplanted -run SynctestPlanted ./internal/k8ssync/

func TestSynctestPlantedBackoffWaitOneTickShortIsCaught(t *testing.T) {
	short := func(ctx context.Context, d time.Duration) error { return sleepCtx(ctx, d-time.Nanosecond) }
	caught := 0
	for i, seed := range backoffSchedSeeds() {
		steps := synctestfuzz.Decode(seed, boOpCount, boMaxSteps, boAdvances)
		var err error
		synctestfuzz.Run(t, func(*testing.T) { err = runBackoffSchedule(steps, short) })
		if err != nil {
			caught++
			t.Logf("seed %d caught the short wait: %v", i, err)
		}
	}
	if caught == 0 {
		t.Fatal("no seed caught a wait 1ns shorter than chosen: the gap oracle is blind")
	}
}

func TestSynctestPlantedBackoffKnownGoodControl(t *testing.T) {
	for i, seed := range backoffSchedSeeds() {
		steps := synctestfuzz.Decode(seed, boOpCount, boMaxSteps, boAdvances)
		var err error
		synctestfuzz.Run(t, func(*testing.T) { err = runBackoffSchedule(steps, nil) })
		if err != nil {
			t.Errorf("seed %d fails against the unmodified loop (oracle false positive): %v", i, err)
		}
	}
}
