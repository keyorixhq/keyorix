package sdkdiff

// FuzzSequence builds a fresh world for every leg of every input and drops it
// when the input ends. A world that outlives its input stays in memory for the
// life of the worker: SQLite's memory is not Go heap, so neither the garbage
// collector nor GOMEMLIMIT returns it (about 3 MB per input before this guard).
//
// Two ways a world outlives its input, two exact signals:
//   - its database left open: every open *sql.DB runs one connection-opener
//     goroutine until it is closed, so the live goroutine count grows by one per
//     world;
//   - the core's last-used coalescer left running: after a flush fails against
//     the closed database it re-arms its timer for good, and the timer keeps the
//     core, its storage and the *gorm.DB reachable. A weak pointer to the world's
//     *gorm.DB shows it: still set after the input ends and the heap is collected.
//     The newest world is exempt: httpserver.NewRouter keeps package-level
//     handler globals, which hold the last router's core until the next world
//     replaces them (one world, bounded).
//
// What it does NOT measure: bytes (it says a world stayed, not how large it is),
// and the SDK legs' subprocesses (they are not built here).

import (
	"fmt"
	"runtime"
	"testing"
	"time"
	"weak"

	httpserver "github.com/keyorixhq/keyorix/server/http"
	"gorm.io/gorm"
)

const (
	// Worlds built after the baseline round. The count is exact (one goroutine per open
	// database), so a few show a leak; more only cost time.
	worldReleaseRounds = 3
	worldReleaseSlack  = 2 // goroutines allowed over the baseline: runtime and timer noise
	// A finished world is let go of in one of two ways, and the wait covers the
	// slower. Its cleanups and connection goroutines drop it within milliseconds.
	// But its request went through the router's middleware.Timeout, a
	// context.WithTimeout of httpserver.RequestTimeout whose cancel stops the
	// timer on return, and the Go runtime keeps a stopped timer in its per-P heap
	// until it is reaped: at once if it is at the head or tail of the heap, else
	// when its own deadline passes. That timer's closure holds the request
	// context -> chi route context -> router -> core -> storage -> *gorm.DB, so a
	// healthy world can stay reachable for up to RequestTimeout after its request.
	// The 20 s this guard waited failed in CI (#6276, #6277); the same holder made
	// TestRequestEchoRunsAreReleased (server/http) fail and was named there from a
	// heap dump. The margin covers a loaded runner running that timer late.
	//
	// A world that really leaks is never collected, so a longer wait costs nothing
	// when the guard is green and only delays the failure when it is red.
	worldReleaseWait = httpserver.RequestTimeout + 30*time.Second
)

// settledGoroutines returns the goroutine count once it has stopped falling:
// a closed database's opener goroutine exits shortly after Close returns.
func settledGoroutines() int {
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

// stillLive returns the indexes in ps not yet collected, retrying GC until
// none is left or worldReleaseWait passes (see there for what holds a healthy
// world that long).
func stillLive(ps []weak.Pointer[gorm.DB]) []int {
	var live []int
	for deadline := time.Now().Add(worldReleaseWait); time.Now().Before(deadline); {
		runtime.GC()
		live = live[:0]
		for i, p := range ps {
			if p.Value() != nil {
				live = append(live, i)
			}
		}
		if len(live) == 0 {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return live
}

func TestSequenceWorldsAreReleased(t *testing.T) {
	var dbs []weak.Pointer[gorm.DB]
	build := func(rounds int) {
		for r := range rounds {
			t.Run(fmt.Sprintf("world/%d", r), func(t *testing.T) {
				w := newWorld(t)
				// An authenticated request stamps the session's last use and arms
				// the coalescer's flush timer, as every leg of a sequence does.
				if code, _ := w.call(w.admin, "GET", "/api/v1/secrets", nil); code != 200 {
					t.Fatalf("list secrets as admin: status %d", code)
				}
				dbs = append(dbs, weak.Make(w.db))
			})
		}
	}
	// One round first: lazy package state (i18n, router globals) is not a leak.
	build(1)
	base := settledGoroutines()
	build(worldReleaseRounds)
	got := settledGoroutines()
	t.Logf("%d worlds: %d goroutines before, %d after", worldReleaseRounds, base, got)
	if got > base+worldReleaseSlack {
		t.Fatalf("%d goroutines after %d worlds, %d before: newWorld leaves its database open "+
			"(close it in t.Cleanup where it is opened; fuzzworld.OpenSQLite does)",
			got, worldReleaseRounds, base)
	}
	if live := stillLive(dbs[:len(dbs)-1]); len(live) > 0 { // the newest world: see the exemption above
		t.Fatalf("worlds %v of %d are still reachable %v after their test ended: something they started "+
			"outlives them (longer than RequestTimeout plus margin, so not the router's request timer; likely the core's "+
			"last-used timer: stop it with StopLastUsed in t.Cleanup)",
			live, len(dbs), worldReleaseWait)
	}
}
