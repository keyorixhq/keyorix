package solewriter

// MUTANT-SOLEWRITER-1: a mutant that makes a loop in this package spin must fail
// the test binary in milliseconds, not grow one process to gigabytes.
//
// The case that was found: `if j < 0` -> `if j >= 0` at tracker.go:423 (the `--`
// comment case of lexStatement). A comment that runs to the end of the text then
// gets j = -1, `i += j` steps back one byte, and the loop reads the same comment
// again for ever, appending a space to the output each round. The unmutated test
// passes in 0.03 s; with the mutant one solewriter.test process reached 6 GB RSS
// and was killed by the machine.
//
// TestMain below is the backstop for every loop of that kind, whichever test
// reaches it first. The explicit regression test for the lexer case follows it.

import (
	"flag"
	"fmt"
	"os"
	"runtime"
	"runtime/metrics"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/testutil/leakcheck"
)

// runawayHeapLimit is the live-plus-uncollected heap the test binary may reach.
// The whole package passes in well under a tenth of it (without and with a
// Postgres DSN), so only a loop that allocates without end gets here.
const runawayHeapLimit = 96 << 20

const runawayPollEvery = 5 * time.Millisecond

// heapObjectsBytes reads the heap size from runtime/metrics, which does not stop
// the world the way runtime.ReadMemStats does.
func heapObjectsBytes(sample []metrics.Sample) uint64 {
	metrics.Read(sample)
	if sample[0].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	return sample[0].Value.Uint64()
}

// watchHeap calls exceeded once, with the heap size, when the heap passes limit,
// and returns.
func watchHeap(limit uint64, stop <-chan struct{}, exceeded func(heap uint64)) {
	sample := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	tick := time.NewTicker(runawayPollEvery)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
			if n := heapObjectsBytes(sample); n > limit {
				exceeded(n)
				return
			}
		}
	}
}

// TestMain ends the process with status 2 when the heap passes
// runawayHeapLimit. That exit is what makes the mutant "killed": `go test`
// reports the package as FAIL, and the memory is gone at once.
//
// The guard is not armed in a fuzz coordinator or worker (see fuzzing);
// seed-corpus replay in a plain `go test` run keeps it.
func TestMain(m *testing.M) {
	flag.Parse()
	stop := make(chan struct{})
	if !fuzzing() {
		go watchHeap(runawayHeapLimit, stop, func(heap uint64) {
			fmt.Fprintf(os.Stderr, "solewriter tests: heap %d MiB passed the %d MiB limit; "+
				"a loop under test does not end (see runaway_guard_test.go)\n", heap>>20, runawayHeapLimit>>20)
			os.Exit(2)
		})
	}
	code := m.Run()
	close(stop)
	code = leakcheck.Check(code)
	os.Exit(code)
}

// fuzzing reports whether this process is a fuzz coordinator or worker
// (-test.fuzz or -test.fuzzworker set). The fuzz engine's own buffers pass
// runawayHeapLimit at once, so the guard would end every fuzz run
// (TestRunawayGuard_LetsFuzzingRun).
func fuzzing() bool {
	for _, name := range []string{"test.fuzz", "test.fuzzworker"} {
		if f := flag.Lookup(name); f != nil {
			if v := f.Value.String(); v != "" && v != "false" {
				return true
			}
		}
	}
	return false
}

// The watchdog itself fires on a heap that grows without end, and stays quiet
// otherwise: a guard nobody has watched fail is not a guard.
func TestWatchHeap_FiresOnRunawayAllocationAndNotBefore(t *testing.T) {
	t.Run("quiet under the limit", func(t *testing.T) {
		stop := make(chan struct{})
		fired := make(chan uint64, 1)
		go watchHeap(1<<40, stop, func(heap uint64) { fired <- heap })
		time.Sleep(4 * runawayPollEvery)
		close(stop)
		select {
		case heap := <-fired:
			t.Fatalf("watchdog fired at %d MiB under a 1 TiB limit", heap>>20)
		default:
		}
	})

	t.Run("fires over the limit", func(t *testing.T) {
		stop := make(chan struct{})
		defer close(stop)
		fired := make(chan uint64, 1)
		sample := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
		limit := heapObjectsBytes(sample) + 8<<20
		go watchHeap(limit, stop, func(heap uint64) { fired <- heap })

		var ballast [][]byte
		deadline := time.After(10 * time.Second)
		for {
			select {
			case heap := <-fired:
				if heap <= limit {
					t.Fatalf("watchdog fired at %d MiB, not over its %d MiB limit", heap>>20, limit>>20)
				}
				runtime.KeepAlive(ballast)
				return
			case <-deadline:
				t.Fatalf("watchdog did not fire within 10 s of the heap passing its limit (%d MiB held)", len(ballast)*4)
			default:
				ballast = append(ballast, make([]byte, 4<<20))
				time.Sleep(2 * time.Millisecond)
			}
		}
	})
}

// lexStatement ends on a `--` comment that has no line end. Run in a goroutine
// with a deadline so that a mutant which loops fails this test by name instead
// of waiting for the watchdog above (which still backs it up).
func TestLexStatement_LineCommentToTheEndOfTheTextTerminates(t *testing.T) {
	for _, sql := range []string{
		"select 1 -- c",
		"select 1 --",
		"--",
		"select 1 -- c\n",
		"select 1 -- c\r\nselect 2 --",
	} {
		type result struct {
			clean string
			ok    bool
		}
		done := make(chan result, 1)
		go func() {
			clean, ok := lexStatement(sql)
			done <- result{clean, ok}
		}()
		select {
		case r := <-done:
			if !r.ok {
				t.Errorf("lexStatement(%q) refused the text", sql)
			}
			if len(r.clean) > len(sql) {
				t.Errorf("lexStatement(%q) grew the text to %d bytes", sql, len(r.clean))
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatalf("lexStatement(%q) did not return within 500 ms (a call takes microseconds)", sql)
		}
	}
}
