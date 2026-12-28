package core

// FuzzFailOpenOracle builds a fresh world (database, core) for every input and
// drops it when the input's test ends. A world whose database is not closed in
// t.Cleanup stays in memory for the life of the process: SQLite's memory is
// cgo memory, so neither GOMEMLIMIT nor the garbage collector returns it, and
// one worker grew to 59 GB in 75 minutes (about 1.6 MB per input).
//
// This guard builds every scenario's world several times (three rounds), each in its
// own subtest as the fuzz callback is, and counts live goroutines. Every open
// *sql.DB runs one connectionOpener goroutine until it is closed, so a world
// that leaves its database open adds exactly one goroutine; the count is
// exact, where the resident memory of the process is noisy. What it does NOT
// measure: bytes (the count says a database stayed open, not how large it is),
// and a database a scenario opens through a helper whose test never builds a
// scenario world.

import (
	"fmt"
	"runtime"
	"testing"
	"time"
)

const (
	// Rounds of every scenario's world after the baseline round. The count is exact (one
	// goroutine per open database), so a few rounds show a leak; hundreds only cost time.
	failOpenWorldRounds = 2
	failOpenWorldSlack  = 2 // goroutines allowed over the baseline: runtime and timer noise
)

// settledOpenerGoroutines returns the goroutine count once it has stopped falling:
// a closed database's opener goroutine exits shortly after Close returns.
func settledOpenerGoroutines() int {
	n := runtime.NumGoroutine()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
		m := runtime.NumGoroutine()
		if m >= n {
			return m
		}
		n = m
	}
	return n
}

func TestFailOpenWorldsCloseTheirDatabases(t *testing.T) {
	if len(failOpenScenarios) == 0 {
		t.Fatal("no fail-open scenarios registered")
	}
	build := func(rounds int) {
		for r := range rounds {
			for _, sc := range failOpenScenarios {
				t.Run(fmt.Sprintf("%s/%d", sc.name, r), func(t *testing.T) { _ = sc.world(t) })
			}
		}
	}
	// One round first: lazy package state (i18n, key derivation caches) is not a leak.
	build(1)
	base := settledOpenerGoroutines()
	rounds := failOpenWorldRounds
	build(rounds)
	got := settledOpenerGoroutines()
	t.Logf("%d scenarios x %d rounds: %d goroutines before, %d after", len(failOpenScenarios), rounds, base, got)
	if got > base+failOpenWorldSlack {
		t.Fatalf("%d goroutines after %d world builds, %d before: a scenario world leaves its database open "+
			"(close it in t.Cleanup in the helper that opens it; the leak is ~1.6 MB of SQLite memory per fuzz input)",
			got, rounds*len(failOpenScenarios), base)
	}
}
