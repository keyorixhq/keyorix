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
	before := liveHeap()
	for range cases {
		runCase(t, spec, k, tg)
	}
	after := liveHeap()

	var grown uint64
	if after > before {
		grown = after - before
	}
	t.Logf("live heap after %d cases: %d -> %d bytes (+%d, %d bytes/case, budget %d)", cases, before, after, grown, grown/cases, perCaseBudget)
	if grown/cases > perCaseBudget {
		t.Errorf("legs retain %d bytes per case after close (budget %d): a leg's database, core, router, listener or connection is not released", grown/cases, perCaseBudget)
	}
}
