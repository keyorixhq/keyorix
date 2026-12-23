//go:build synctestplanted

package core

import (
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/testutil/synctestfuzz"
)

// Planted-defect checks for FuzzLastUsedCoalescerSchedule (SYNCTEST-HARNESS-1,
// docs/fuzzing/synctest-preregistration.md). Each plants one defect through
// the store-write hook, runs the hand-written seeds only, and requires the
// harness to catch it. A leak or a hang kills the process, so those run in a
// child process (synctestfuzz.RunChild) and the parent asserts on its output.
// The known-good control runs the same seeds with no defect and must pass;
// it is the reason the seeds are executed here at all (the fuzz target itself
// is never run in this file).
// Run with: go test -tags synctestplanted -run SynctestPlanted ./internal/core/

func runLUSeeds(t *testing.T, plant func(*lastUsedCoalescer, *luStore)) {
	t.Helper()
	for i, seed := range luSchedSeeds() {
		steps := synctestfuzz.Decode(seed, luOpCount, luMaxSteps, luAdvances)
		synctestfuzz.Run(t, func(t *testing.T) {
			if err := runLastUsedSchedule(steps, plant); err != nil {
				t.Errorf("seed %d: %v", i, err)
			}
		})
	}
}

func TestSynctestPlantedLastUsedKnownGoodControl(t *testing.T) {
	runLUSeeds(t, nil)
}

// A write that starts a goroutine and never stops it (a forgotten cancel or a
// worker with no exit path). The bubble refuses to end with it still blocked.
func TestSynctestPlantedLastUsedLeakedGoroutineIsCaught(t *testing.T) {
	const name = "TestSynctestPlantedLastUsedLeakedGoroutineIsCaught"
	if synctestfuzz.IsChild(name) {
		runLUSeeds(t, func(_ *lastUsedCoalescer, st *luStore) {
			st.plantedWrite = func() {
				never := make(chan struct{})
				go func() { <-never }()
			}
		})
		return
	}
	synctestfuzz.RequireChildFailure(t, name, []string{"main bubble goroutine has exited but blocked goroutines remain"})
}

// A write that holds the coalescer's own mutex across a timer (a sleep while
// locked). Any goroutine that then needs the mutex (record, Stop) blocks on
// it, which is not durably blocking, so virtual time stops and the holder's
// sleep never ends: a real-time hang that only the watchdog reports.
func TestSynctestPlantedLastUsedLockHeldAcrossTimerIsCaught(t *testing.T) {
	const name = "TestSynctestPlantedLastUsedLockHeldAcrossTimerIsCaught"
	if synctestfuzz.IsChild(name) {
		runLUSeeds(t, func(a *lastUsedCoalescer, st *luStore) {
			st.plantedWrite = func() {
				a.mu.Lock()
				time.Sleep(10 * time.Second)
				a.mu.Unlock()
			}
		})
		return
	}
	synctestfuzz.RequireChildFailure(t, name, []string{synctestfuzz.HangMarker, "sync.(*Mutex).Lock"}, synctestfuzz.HangBudgetEnv+"=2s")
}

// Not one of the three pre-registered defects: evidence that the staleness
// oracle is not vacuous. A timer three times slower than the interval leaves
// a healthy-store stamp unwritten past t + 2*interval.
func TestSynctestPlantedLastUsedSlowTimerIsCaught(t *testing.T) {
	caught := 0
	for i, seed := range luSchedSeeds() {
		steps := synctestfuzz.Decode(seed, luOpCount, luMaxSteps, luAdvances)
		var err error
		synctestfuzz.Run(t, func(*testing.T) {
			err = runLastUsedSchedule(steps, func(a *lastUsedCoalescer, _ *luStore) { a.interval = 3 * lastUsedFlushInterval })
		})
		if err != nil {
			caught++
			t.Logf("seed %d caught the slow timer: %v", i, err)
		}
	}
	if caught == 0 {
		t.Fatal("no seed caught a timer three times slower than the interval: the staleness oracle is vacuous")
	}
}
