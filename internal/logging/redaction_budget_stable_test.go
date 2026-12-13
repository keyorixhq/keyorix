package logging

import (
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/resguard"
)

// lg1PoolRefill is one regexp scratch refill (~37 KB measured, see lg1StableVerdict),
// rounded up; the tests below spend it directly so they do not depend on which
// regexp, GC or -race state the process is in.
const lg1PoolRefill = 40 << 10

var lg1Sink [][]byte

// lg1AllocN allocates n refills' worth of bytes that escape, so the alloc delta of
// the window it runs in is at least n*lg1PoolRefill.
func lg1AllocN(n int) {
	lg1Sink = lg1Sink[:0]
	for range n {
		lg1Sink = append(lg1Sink, make([]byte, lg1PoolRefill))
	}
}

func lg1TestBudget(t *testing.T) resguard.Budget {
	t.Helper()
	b, err := resguard.LoadBudget(lg1BudgetPath)
	if err != nil {
		t.Fatalf("committed budget: %v", err)
	}
	return b
}

// TestLG1StableVerdict drives lg1StableVerdict with REAL Probe measurements against
// the COMMITTED budget (testdata/resguard-logging.json, unchanged by the fix).
// "noise" spends 9 refills (~360 KB, the CI failure was 302 KB against 272 KB) on the
// first execution of the window only, which is what a run of pool misses looks
// like; "amplification" spends them on every execution, which is what an input that
// really costs that much looks like.
func TestLG1StableVerdict(t *testing.T) {
	const inputLen = 15 // the failing seed in CI run 48290042851
	budget := lg1TestBudget(t)

	run := func(t *testing.T, work func()) (failMsg, cleared string, remeasured int, first resguard.Cost) {
		t.Helper()
		p := resguard.New(t, resguard.Options{SampleEvery: 1})
		rp := resguard.New(t, resguard.Options{SampleEvery: 1})
		first = p.Measure(inputLen, work)
		failMsg, cleared = lg1StableVerdict(budget, first, func() resguard.Cost {
			remeasured++
			return rp.Measure(inputLen, work)
		})
		return
	}

	t.Run("noise on the first execution only is cleared by a re-measurement", func(t *testing.T) {
		calls := 0
		failMsg, cleared, remeasured, first := run(t, func() {
			calls++
			if calls == 1 {
				lg1AllocN(9)
			}
		})
		// Premise: the pre-fix verdict (one Budget.Check) fails this very sample.
		if !budget.Check(func(string, ...any) {}, first) {
			t.Fatalf("premise: the noisy first sample (alloc=%d) is within budget, the test proves nothing", first.AllocBytes)
		}
		if failMsg != "" {
			t.Fatalf("noise failed the input: %s", failMsg)
		}
		if remeasured != 1 || !strings.Contains(cleared, "not reproduced on re-measurement 1/") {
			t.Fatalf("want cleared on the first re-measurement, got remeasured=%d cleared=%q", remeasured, cleared)
		}
	})

	t.Run("amplification that reproduces still fails", func(t *testing.T) {
		failMsg, cleared, remeasured, _ := run(t, func() { lg1AllocN(9) })
		if cleared != "" {
			t.Fatalf("a reproducible amplification was cleared: %s", cleared)
		}
		if remeasured != lg1StableRetries || !strings.Contains(failMsg, "alloc_bytes=") || !strings.Contains(failMsg, "reproduced on all") {
			t.Fatalf("want failure after %d re-measurements naming alloc_bytes, got remeasured=%d msg=%q", lg1StableRetries, remeasured, failMsg)
		}
	})

	t.Run("within budget costs nothing and never re-measures", func(t *testing.T) {
		failMsg, cleared, remeasured, _ := run(t, func() { lg1AllocN(1) })
		if failMsg != "" || cleared != "" || remeasured != 0 {
			t.Fatalf("within-budget input: failMsg=%q cleared=%q remeasured=%d", failMsg, cleared, remeasured)
		}
	})

	t.Run("a re-measurement without an exact alloc delta never clears", func(t *testing.T) {
		p := resguard.New(t, resguard.Options{SampleEvery: 1})
		first := p.Measure(inputLen, func() { lg1AllocN(9) })
		failMsg, cleared := lg1StableVerdict(budget, first, func() resguard.Cost { return resguard.Cost{InputLen: inputLen} })
		if cleared != "" || failMsg == "" {
			t.Fatalf("an unmeasured re-measurement cleared the verdict: failMsg=%q cleared=%q", failMsg, cleared)
		}
	})
}
