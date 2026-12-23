package authzdiff

import (
	"os"
	"os/exec"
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

// legMemChildEnv marks the child process that does the measurement.
const legMemChildEnv = "AUTHZDIFF_LEGMEM_CHILD"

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
// The figure is process-wide HeapAlloc after a forced GC, so it depends on what
// the process ran before: in a 54-test -race -cover shard (17-28 MB of live heap
// and goroutines that earlier tests left behind) one window read 144-229 KB per
// case against ~59 KB for the test alone. The test therefore re-runs itself in a
// fresh child process (the same pattern as server/admin's core-dump test) and
// measures one window there. Retrying and keeping the best window is not an
// option: the pipes' deadline timers release memory as fast as new cases add it,
// so later windows read on a level that no longer rises and hide a regression of
// the second kind above (a 4x larger legConnBuf passed a best-of-3 loop).
//
// It runs in the normal test job (no AUTHZDIFF_SWEEP): a few dozen cases take
// about a second in total.
func TestLegsReleaseMemoryPerCase(t *testing.T) {
	if os.Getenv(legMemChildEnv) == "1" {
		measureLegsReleaseMemory(t)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestLegsReleaseMemoryPerCase$", "-test.count=1", "-test.v") // #nosec G204 -- re-runs this test binary
	cmd.Env = append(os.Environ(), legMemChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("fresh-process measurement failed: %v\n%s", err, tail(string(out), 40))
	}
	t.Logf("child:\n%s", tail(string(out), 12))
}

func measureLegsReleaseMemory(t *testing.T) {
	const (
		warm  = 8
		cases = 40
		// Live-heap growth allowed per case after a forced GC. Measured: ~2.3 MB
		// per case on main, ~44-59 KB after the fix (the two legConnBuf pipes that
		// the deadline timers still hold). 128 KiB is ~2-3x above the fixed figure
		// and ~17x below main; a 4x larger legConnBuf pipe size already fails it.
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
	perCase := grown / cases
	t.Logf("live heap after %d cases: %d -> %d bytes (+%d, %d bytes/case, budget %d)", cases, before, after, grown, perCase, perCaseBudget)
	if perCase > perCaseBudget {
		t.Errorf("legs retain %d bytes per case after close (budget %d): a leg's database, core, router, listener or connection is not released", perCase, perCaseBudget)
	}
}
