// panic_dump_reuse_test.go -- world reuse for FuzzPanicDumpCanary and its equivalence gate.
package faultops

import (
	"fmt"
	"slices"
	"testing"

	"github.com/keyorixhq/keyorix/internal/i18n"
)

// newPanicDumpReuseFixture is newPanicDumpFixture with ONE world per fixture, reset in
// place (resetForReuse) on every newWorld call instead of built from scratch: building
// the world (schema migration, router, gRPC server) was 71% of an execution's CPU. The
// backend follows the environment (SQLite unless the PostgreSQL DSN is set).
func newPanicDumpReuseFixture(tb testing.TB) *panicDumpFixture {
	tb.Helper()
	fx := newPanicDumpFixture(tb)
	w := buildReusableFaultWorld(tb, nil)
	fx.newWorld = func(t *testing.T) *faultWorld {
		w.resetForReuse(t, nil)
		return w
	}
	return fx
}

// TestPanicDumpCanary_ReuseMatchesFreshWorlds is the equivalence gate for the reuse:
// every seed input gives the same verdict (invalid, fired, panicked, findings) on a
// reused world, in corpus order, as on a world built from scratch. A leak of state
// across inputs (an audit chain head, a cache, a metric) would show as a difference.
func TestPanicDumpCanary_ReuseMatchesFreshWorlds(t *testing.T) {
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(i18n.ResetForTesting)
	corpus := panicDumpCorpus()

	// One fixture at a time: each registers the same Prometheus control gauge.
	collect := func(name string, mk func(testing.TB) *panicDumpFixture) []panicDumpResult {
		out := make([]panicDumpResult, len(corpus))
		t.Run(name, func(t *testing.T) {
			fx := mk(t)
			for i, c := range corpus {
				// Each input in its own t.Run: a fresh world stays open until its test ends.
				t.Run(fmt.Sprint(i), func(t *testing.T) {
					out[i] = runPanicDump(t, fx, c, panicDumpRules(), nil)
				})
			}
		})
		return out
	}
	fresh := collect("fresh", func(tb testing.TB) *panicDumpFixture { return newPanicDumpFixture(tb) })
	reused := collect("reused", newPanicDumpReuseFixture)

	for i := range corpus {
		a, b := fresh[i], reused[i]
		slices.Sort(a.findings)
		slices.Sort(b.findings)
		if a.invalid != b.invalid || a.fired != b.fired || a.panicked != b.panicked || !slices.Equal(a.findings, b.findings) {
			t.Errorf("input %d (%+v): fresh=%s reused=%s", i, corpus[i], fmt.Sprintf("%+v", a), fmt.Sprintf("%+v", b))
		}
		if b.invalid != "" || !b.fired || !b.panicked || len(b.findings) != 0 {
			t.Errorf("input %d (%+v): the reused world did not give a clean, fired, panicking run: %+v", i, corpus[i], b)
		}
	}
}
