package core

import (
	"strings"
	"testing"
	"time"
)

// settleHelperProbes is how many goroutines each case starts. Ambient goroutines
// of earlier tests can still be exiting while this test runs and would mask a
// single probe (the count dropping by one looks like the probe exiting); a few
// dozen cannot be masked.
const settleHelperProbes = 50

// parkedForSettleHelperTest blocks until release is closed. Its name is what the
// stack dump of a stuck goroutine must show.
func parkedForSettleHelperTest(release <-chan struct{}) { <-release }

// TestGoroutinesBackToHelper keeps the settle helper behind
// TestFailOpenWorldsCloseTheirDatabases from going vacuous in either direction:
// goroutines that exit late (100 ms) must be waited for, and ones that never
// exit must fail within the window and be named in the dump. It does not test
// the fail-open guard itself, only the helper's two outcomes.
func TestGoroutinesBackToHelper(t *testing.T) {
	t.Run("slow exit settles", func(t *testing.T) {
		base := settledOpenerGoroutines()
		for range settleHelperProbes {
			go func() { time.Sleep(100 * time.Millisecond) }()
		}
		start := time.Now()
		got, dump := goroutinesBackTo(base, 5*time.Second)
		if got > base || dump != "" {
			t.Fatalf("goroutines that exit after 100ms must settle: got %d want <= %d, dump:\n%s", got, base, dump)
		}
		if time.Since(start) < 50*time.Millisecond {
			t.Fatalf("helper returned after %s: it did not wait for the slow goroutines", time.Since(start))
		}
	})

	t.Run("stuck goroutine fails within the window and is named", func(t *testing.T) {
		base := settledOpenerGoroutines()
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		for range settleHelperProbes {
			go parkedForSettleHelperTest(release)
		}
		const window = 300 * time.Millisecond
		start := time.Now()
		got, dump := goroutinesBackTo(base, window)
		elapsed := time.Since(start)
		if got <= base {
			t.Fatalf("goroutines that never exit were not seen: got %d, base %d", got, base)
		}
		if elapsed < window || elapsed > window+3*time.Second {
			t.Fatalf("helper returned after %s, want about %s", elapsed, window)
		}
		if !strings.Contains(dump, "parkedForSettleHelperTest") {
			t.Fatalf("dump does not name the stuck goroutines' stack:\n%s", dump)
		}
	})
}
