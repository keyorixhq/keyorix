package admission

// ADMISSION-TESTS-1 item 4: config edges, disabled as a true no-op, and a
// restart or reload that leaves no stuck limiter.

import (
	"context"
	"math"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestLimiter_ConfigEdges: a zero or negative cap builds no limiter (the boot
// refuses it before, TestAdmissionConfig_RefusesInvalidValues); a huge cap
// costs no memory per slot and admits without refusing; negative optional
// values fall back to their defaults rather than to a zero that would refuse
// everything.
func TestLimiter_ConfigEdges(t *testing.T) {
	for _, n := range []int{0, -1, math.MinInt} {
		require.Nil(t, New(config.AdmissionConfig{Enabled: true, MaxInFlight: n}), n)
		require.Nil(t, For(&config.AdmissionConfig{Enabled: true, MaxInFlight: n}), n)
	}

	t.Run("huge caps", func(t *testing.T) {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		l := newTestLimiter(t, config.AdmissionConfig{MaxInFlight: math.MaxInt, MaxWaiting: math.MaxInt, ExportMaxInFlight: math.MaxInt})
		runtime.ReadMemStats(&after)
		require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(1<<20), "a huge cap must not allocate per slot")
		base := snap()
		var rels []func()
		for i := range 2000 {
			c := Normal
			if i%2 == 1 {
				c = Export
			}
			rel, r := l.Admit(context.Background(), HTTP, c)
			require.Equal(t, Admitted, r, i)
			rels = append(rels, rel)
		}
		for _, rel := range rels {
			rel()
		}
		requireDrained(t, l, base)
	})

	t.Run("negative optional values use defaults", func(t *testing.T) {
		l := newTestLimiter(t, config.AdmissionConfig{MaxInFlight: 2, MaxWaiting: -3, ExportMaxInFlight: -1, RetryAfterSeconds: -1, MaxWait: "-1s"})
		require.Equal(t, int64(2), l.maxWaiting, "negative max_waiting = max_in_flight")
		require.Equal(t, 2, cap(l.exports), "negative export_max_in_flight = max(max_in_flight/16, 2) capped at max_in_flight")
		require.Equal(t, config.DefaultAdmissionMaxWait, l.maxWait)
		require.Equal(t, config.DefaultAdmissionRetryAfterSeconds, l.retryAfter)
		rel, r := l.Admit(context.Background(), HTTP, Normal)
		require.Equal(t, Admitted, r, "a negative optional value must not refuse everything")
		rel()
	})

	t.Run("max_in_flight 1 still has one export slot", func(t *testing.T) {
		l := newTestLimiter(t, config.AdmissionConfig{MaxInFlight: 1})
		rel, r := l.Admit(context.Background(), HTTP, Export)
		require.Equal(t, Admitted, r)
		rel()
	})
}

// TestLimiter_DisabledIsATrueNoOp: with server.admission.enabled false, For
// returns nil without remembering the config, and Admit on it starts no
// goroutine and touches no metric. The transports never call Admit on a nil
// limiter (they return the next handler itself); their zero-allocation no-op is
// pinned in server/middleware and server/grpc/interceptors.
func TestLimiter_DisabledIsATrueNoOp(t *testing.T) {
	entries := func() int {
		n := 0
		shared.Range(func(any, any) bool { n++; return true })
		return n
	}
	before := entries()
	cfg := &config.AdmissionConfig{Enabled: false, MaxInFlight: 1}
	l := For(cfg)
	require.Nil(t, l)
	require.Equal(t, before, entries(), "a disabled config is not stored")

	base := snap()
	g := runtime.NumGoroutine()
	for range 1000 {
		rel, r := l.Admit(context.Background(), HTTP, Normal)
		require.Equal(t, Admitted, r)
		rel()
	}
	require.LessOrEqual(t, runtime.NumGoroutine(), g, "a disabled limiter must not start goroutines")
	after := snap()
	require.Empty(t, refusedDelta(base, after))
	require.Empty(t, exemptDelta(base, after))
	require.Equal(t, base.inFlight, after.inFlight)
	require.Equal(t, base.waitCounts, after.waitCounts)
}

// TestLimiter_RestartGetsAFreshLimiter: a config reload or restart builds a new
// *config.AdmissionConfig; For gives it a new limiter with every slot free even
// while the old one is saturated with a queue, and the old one still drains to
// zero as its requests finish. Many goroutines asking For for the same new config
// at once all get the one limiter.
func TestLimiter_RestartGetsAFreshLimiter(t *testing.T) {
	old := &config.AdmissionConfig{Enabled: true, MaxInFlight: 1, MaxWaiting: 1, MaxWait: "5s"}
	lOld := For(old)
	require.NotNil(t, lOld, "an enabled config with max_in_flight 1 gets its own limiter")
	base := snap()
	hold, r := lOld.Admit(context.Background(), HTTP, Normal)
	require.Equal(t, Admitted, r)
	ctx, cancel := context.WithCancel(context.Background())
	var parked sync.WaitGroup
	parked.Go(func() { _, _ = lOld.Admit(ctx, HTTP, Normal) })
	require.Eventually(t, func() bool { return lOld.waiting.Load() == 1 }, time.Second, time.Millisecond)

	reloaded := *old
	var got sync.Map
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() { got.Store(For(&reloaded), true) })
	}
	wg.Wait()
	n := 0
	got.Range(func(any, any) bool { n++; return true })
	require.Equal(t, 1, n, "concurrent For on one config must agree on one limiter")
	lNew := For(&reloaded)
	require.NotSame(t, lOld, lNew)
	rel, r := lNew.Admit(context.Background(), HTTP, Normal)
	require.Equal(t, Admitted, r, "the reloaded limiter is not stuck behind the old one's slots")
	rel()

	cancel()
	parked.Wait()
	hold()
	requireDrained(t, lOld, base)
	require.Zero(t, len(lNew.slots))
}
