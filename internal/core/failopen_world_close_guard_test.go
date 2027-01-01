package core

// FuzzFailOpenOracle builds a fresh world (database, core) for every input and
// drops it when the input's test ends. A world whose database is not closed in
// t.Cleanup stays in memory for the life of the process: SQLite's memory is
// cgo memory, so neither GOMEMLIMIT nor the garbage collector returns it, and
// one worker grew to 59 GB in 75 minutes (about 1.6 MB per input).
//
// A second leak keeps the Go heap growing: the last-used coalescer. A decision
// that records a last-used stamp arms a 30s timer; once the test's database is
// closed the flush fails and the timer re-arms for good, so the whole world stays
// reachable (about 29 KB per input, no goroutine).
//
// This guard builds every scenario's world and runs its decision, a baseline round
// and then failOpenWorldRounds more, each in its own subtest as the fuzz callback
// is. It counts live goroutines (every open *sql.DB runs one connectionOpener
// goroutine until it is closed, so a world that leaves its database open adds
// exactly one; the count is exact, where the resident memory of the process is
// noisy) and compares the Go heap after a full collection. What it does NOT
// measure: SQLite's cgo memory (the goroutine count says a database stayed open,
// not how large it is), and a database a scenario opens through a helper whose
// test never builds a scenario world.

import (
	"bytes"
	"fmt"
	"runtime"
	"runtime/pprof"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	// Rounds of every scenario's world after the baseline round. The count is exact (one
	// goroutine per open database), so a few rounds show a leak; hundreds only cost time.
	failOpenWorldRounds = 3
	// How long the goroutine count gets to fall back to the baseline. A closed
	// database's opener goroutine exits shortly after Close returns, but on a loaded
	// CI runner "shortly" was long enough for a fixed slack of 2 to see +5 (a leak
	// stays above the baseline for ever, so a generous deadline costs nothing when
	// the code is right).
	failOpenWorldSettle = 20 * time.Second
	// Heap bytes allowed over the baseline. A leaked coalescer adds about 29 KB per
	// world; the fixed code adds about 0.1 MB over the whole run.
	failOpenWorldHeapSlack = 1 << 20
)

// settledOpenerGoroutines returns the goroutine count once it has stopped falling:
// a closed database's opener goroutine exits shortly after Close returns. It
// serves the baseline; the final count is awaited by goroutinesBackTo.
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

// goroutinesBackTo polls until the goroutine count is at most base or the settle
// window passes, and returns the last count with a dump of the live goroutines
// (grouped by stack, capped) for the failure message: what is still running is
// what leaked. The window is a parameter so TestGoroutinesBackToHelper can
// exercise the timeout path in milliseconds.
func goroutinesBackTo(base int, settle time.Duration) (got int, dump string) {
	deadline := time.Now().Add(settle)
	for {
		runtime.GC()
		got = runtime.NumGoroutine()
		if got <= base || !time.Now().Before(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got <= base {
		return got, ""
	}
	return got, rarestStacksFirst()
}

// rarestStacksFirst dumps the live goroutines grouped by stack with the groups
// that have the fewest goroutines first, capped. A single stuck goroutine is
// the one that matters and must not sit behind hundreds of identical stacks
// (a whole-package run has ~1000 database openers of other tests) that would
// use up the cap.
func rarestStacksFirst() string {
	var buf bytes.Buffer
	_ = pprof.Lookup("goroutine").WriteTo(&buf, 1)
	// The "goroutine profile: total N" header shares a paragraph with the first group.
	header, rest, _ := strings.Cut(strings.TrimSpace(buf.String()), "\n")
	groups := strings.Split(rest, "\n\n")
	// Tests paused in t.Parallel are not leaks and a whole-package run has hundreds
	// of them, each its own one-goroutine group: list them after everything else.
	const parkedTestPenalty = 1 << 20
	count := func(g string) int {
		n, _, _ := strings.Cut(g, " @")
		c, _ := strconv.Atoi(n)
		if strings.Contains(g, "testing.(*T).Parallel") {
			c += parkedTestPenalty
		}
		return c
	}
	sort.SliceStable(groups, func(i, j int) bool { return count(groups[i]) < count(groups[j]) })
	const maxDump = 32 << 10
	var out strings.Builder
	out.WriteString(header + "\n")
	for i, g := range groups {
		if out.Len()+len(g) > maxDump {
			fmt.Fprintf(&out, "... (%d more stack groups, most common omitted)", len(groups)-i)
			break
		}
		out.WriteString(g)
		out.WriteString("\n\n")
	}
	return out.String()
}

// settledHeap returns HeapAlloc after three collections.
func settledHeap() uint64 {
	for range 3 {
		runtime.GC()
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapAlloc
}

func TestFailOpenWorldsCloseTheirDatabases(t *testing.T) {
	if len(failOpenScenarios) == 0 {
		t.Fatal("no fail-open scenarios registered")
	}
	build := func(rounds int) {
		for r := range rounds {
			for _, sc := range failOpenScenarios {
				t.Run(fmt.Sprintf("%s/%d", sc.name, r), func(t *testing.T) {
					w := sc.world(t)
					_ = w.op()
				})
			}
		}
	}
	// One round first: lazy package state (i18n, key derivation caches) is not a leak.
	build(1)
	base := settledOpenerGoroutines()
	baseHeap := settledHeap()
	rounds := failOpenWorldRounds
	build(rounds)
	got, dump := goroutinesBackTo(base, failOpenWorldSettle)
	gotHeap := settledHeap()
	t.Logf("%d scenarios x %d rounds: %d goroutines before, %d after; heap %d bytes before, %d after",
		len(failOpenScenarios), rounds, base, got, baseHeap, gotHeap)
	if got > base {
		t.Fatalf("%d goroutines after %d world builds, %d before, still not back after %s: a scenario world leaves "+
			"its database open (close it in t.Cleanup in the helper that opens it; the leak is ~1.6 MB of SQLite memory "+
			"per fuzz input). Live goroutines:\n%s",
			got, rounds*len(failOpenScenarios), base, failOpenWorldSettle, dump)
	}
	if gotHeap > baseHeap+failOpenWorldHeapSlack {
		t.Fatalf("heap grew from %d to %d bytes over %d world builds: a scenario world stays reachable after its test "+
			"(stop the last-used coalescer in t.Cleanup, after the database's Close is registered; see newBootstrappedCore)",
			baseHeap, gotHeap, rounds*len(failOpenScenarios))
	}
}
