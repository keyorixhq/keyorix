package authzdiff

import (
	"runtime"
	"slices"
	"testing"
)

// liveHeap returns the bytes of live heap after two forced collections (the
// second reclaims what finalizers and the first sweep released).
func liveHeap() uint64 {
	runtime.GC()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapAlloc
}

// TestLegsReleaseMemoryPerCase pins the memory contract of the sweep: a case
// builds three legs (core, REST, gRPC), and closing them must give back what
// they allocated, so the sweep's peak does not grow with the number of cases.
// The sweep runs ~76k cases in one process against a 6 GB cap, so what a case
// leaves reachable after its legs close multiplies by the case count.
//
// Two things used to be left behind, both measured on main:
//   - core's last-used flush timer was never stopped, so after the first
//     authenticated request it kept the whole leg (core, storage, DB and its
//     parsed gorm schemas) reachable for good: ~140 KB per case;
//   - each gRPC connection's two in-memory pipes (1 MiB each) stay reachable
//     until their deadline timers fire: ~2.1 MB per case while the sweep runs.
//
// It runs in the normal test job (no AUTHZDIFF_SWEEP): a few dozen cases take
// about a second in total.
func TestLegsReleaseMemoryPerCase(t *testing.T) {
	const (
		warm  = 8
		cases = 40
		// Windows of `cases` cases measured before the test gives up (see below).
		maxWindows = 3
		// Live-heap growth allowed per case after a forced GC. Measured: ~2.3 MB
		// per case on main, ~44 KB after the fix (the two legConnBuf pipes that
		// the deadline timers still hold). 128 KiB is ~3x above the fixed figure
		// and ~17x below main, so noise cannot trip it and either regression
		// cannot hide under it.
		perCaseBudget = 128 << 10
	)
	specs := withDerived(t, ops())
	i := slices.IndexFunc(specs, func(s opSpec) bool { return s.name == "secret.update" })
	if i < 0 {
		t.Fatal("secret.update op not found")
	}
	spec := specs[i]
	tg := spec.targets[0]
	k := caseKey{Op: spec.name, Principal: pkNone, Target: tg.String(), variation: defaultVariation}

	// Warm-up pays the one-time costs (template, controls, gorm schema cache, chi,
	// grpc package state) so they are not charged to the per-case figure.
	for range warm {
		runCase(t, spec, k, tg)
	}

	// The figure is process-wide HeapAlloc after a forced GC, so on a loaded or
	// instrumented runner (-race plus coverage, a shard of 54 tests) one window can
	// read well above the per-case cost: four merge_group runs of authzdiff-1 on
	// 2026-12-23 read 144-229 KB per case against 18-56 KB for the same test alone
	// and for the whole shard locally. A real leak is not noise: it grows in every
	// window. So measure up to maxWindows consecutive windows and fail only if the
	// best one is still over the budget; the common case stops after one.
	best := ^uint64(0)
	for w := 1; w <= maxWindows; w++ {
		before := liveHeap()
		for range cases {
			runCase(t, spec, k, tg)
		}
		after := liveHeap()

		var grown uint64
		if after > before {
			grown = after - before
		}
		perCase := grown / cases
		t.Logf("window %d: live heap after %d cases: %d -> %d bytes (+%d, %d bytes/case, budget %d)", w, cases, before, after, grown, perCase, perCaseBudget)
		best = min(best, perCase)
		if best <= perCaseBudget {
			break
		}
	}
	if best > perCaseBudget {
		t.Errorf("legs retain %d bytes per case after close in the best of %d windows (budget %d): a leg's database, core, router, listener or connection is not released", best, maxWindows, perCaseBudget)
	}
}
