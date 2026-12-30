package core

// A stopped time.Timer is not dropped by the runtime at once: it stays in its
// P's timer heap, func and all, until that P reaps it (when it reaches the head
// or tail of the heap, or its original deadline passes). Whether that happens
// at once depends on what else is in the heap, so a test cannot rely on the
// runtime keeping it. This one holds the stopped *time.Timer itself, which is
// what the heap does, and asserts that the timer keeps nothing of the
// coalescer reachable: not its write hook and not what the hook closes over
// (in production the core, its storage and the *gorm.DB).
//
// Why it matters: test worlds call StopLastUsed in t.Cleanup and guards then
// check, right after, that the world was collected
// (TestFailOpenWorldsCloseTheirDatabases measures the heap at once;
// scripts/fuzzing/sdkdiff TestSequenceWorldsAreReleased waits). A timer func
// bound to the coalescer pinned the whole world for up to
// lastUsedFlushInterval after Stop.
//
// What it does NOT verify: when the runtime actually reaps a stopped timer
// (that is runtime behaviour), or other timers that hold a world, such as
// chi's request timer (see the sdkdiff guard).

import (
	"context"
	"runtime"
	"testing"
	"time"
	"weak"
)

type lastUsedStopSentinel struct{ _ [64]byte }

// armAndStop arms the coalescer's timer with a write hook closing over a
// sentinel, stops the coalescer, and returns only the stopped timer and a weak
// pointer to the sentinel, so nothing else on the caller's stack holds either.
func armAndStop(t *testing.T) (*time.Timer, weak.Pointer[lastUsedStopSentinel]) {
	t.Helper()
	s := &lastUsedStopSentinel{}
	a := newLastUsedCoalescer(time.Hour, lastUsedMaxPending)
	a.write = func(context.Context, lastUsedKey, time.Time) error {
		_ = s
		return nil
	}
	a.record(lastUsedKey{lastUsedSession, 1}, time.Now())
	a.mu.Lock()
	tm := a.timer
	a.mu.Unlock()
	if tm == nil {
		t.Fatal("record did not arm the flush timer")
	}
	a.Stop(context.Background())
	return tm, weak.Make(s)
}

func TestLastUsedCoalescer_StoppedTimerHoldsNothing(t *testing.T) {
	tm, ws := armAndStop(t)
	for range 3 {
		runtime.GC()
	}
	if ws.Value() != nil {
		t.Fatal("a stopped flush timer keeps the coalescer's write hook (and what it closes over) reachable: " +
			"the runtime may keep a stopped timer until its deadline, so Stop must cut the timer func's link to the coalescer")
	}
	runtime.KeepAlive(tm)
}
