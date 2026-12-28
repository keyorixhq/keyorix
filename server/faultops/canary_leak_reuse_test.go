// canary_leak_reuse_test.go -- the soundness gate for the world reuse in
// TestCanaryLeakAcrossSecretOperations and FuzzCanaryLeakUnderFault.
//
// Both used to build a fresh world per cell and now reset one reusable world per
// sweep (or fuzz worker). TestWorldReuseSoundness replays the storage-fault fuzz
// corpus, not these cells. This gate runs every secret-touching op's sweep cells
// (no fault, first and last storage call with an error and with a panic) on fresh
// worlds and on one reused world, forward and reversed, and requires the same
// observable verdict: op result, whether the fault fired, the storage call sequence
// and how many audit events the run wrote. Its red half plants a leak in the table
// reset (leakTableForTest) and requires the comparison to differ.
package faultops

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// canaryCellVerdict is what a sweep cell shows from outside, minus ids and times.
type canaryCellVerdict struct {
	Success bool
	Fired   bool
	Calls   []string
	Audit   int
	Skipped bool   // Setup or Execute errored: the sweep skips such a cell
	Rows    string // row counts of the tables the secret ops write, after the cell
}

// canaryRowCountTables are the tables whose size after a cell the gate compares: a
// reset that leaves rows in one shows up as a different count.
var canaryRowCountTables = []string{"secret_nodes", "secret_versions", "audit_events", "users"}

func canaryRowCounts(w *faultWorld) string {
	out := ""
	for _, tbl := range canaryRowCountTables {
		var n int64
		w.db.Table(tbl).Count(&n)
		out += fmt.Sprintf("%s=%d,", tbl, n)
	}
	return out
}

func (v canaryCellVerdict) String() string {
	return fmt.Sprintf("{ok=%v fired=%v audit=%d skipped=%v calls=%v rows=%s}", v.Success, v.Fired, v.Audit, v.Skipped, v.Calls, v.Rows)
}

func (v canaryCellVerdict) equal(o canaryCellVerdict) bool {
	return v.Success == o.Success && v.Fired == o.Fired && v.Audit == o.Audit &&
		v.Skipped == o.Skipped && v.Rows == o.Rows && slices.Equal(v.Calls, o.Calls)
}

// canaryCellVerdictIn runs one cell on w the way runCanaryLeakCheckIn does (Setup
// unfaulted, arm, Execute) and returns what it observed.
func canaryCellVerdictIn(w *faultWorld, op operation, fault *faultstorage.FaultSpec) canaryCellVerdict {
	ctx := context.Background()
	var state any
	var err error
	if op.Setup != nil {
		if state, err = op.Setup(ctx, w); err != nil {
			return canaryCellVerdict{Skipped: true}
		}
	}
	drainAllBackgroundGoroutines()
	beforeAudit := maxAuditEventID(w)
	before := len(w.faulty.Calls())
	if fault != nil {
		w.faulty.Arm(fault)
	}
	res, err := op.Execute(ctx, w, state)
	drainAllBackgroundGoroutines()
	if err != nil {
		return canaryCellVerdict{Skipped: true}
	}
	var calls []string
	for _, c := range w.faulty.Calls()[before:] {
		calls = append(calls, c.Method)
	}
	return canaryCellVerdict{
		Success: res.Success,
		Fired:   w.faulty.Fired(),
		Calls:   calls,
		Audit:   int(maxAuditEventID(w) - beforeAudit),
		Rows:    canaryRowCounts(w),
	}
}

// canaryReuseCell is one sweep cell: an op and the fault to arm (nil: none).
type canaryReuseCell struct {
	op    operation
	fault *faultstorage.FaultSpec
	name  string
}

// canaryReuseCells lists the sweep's cells for every secret-touching op, picking the
// faulted methods the same way TestCanaryLeakAcrossSecretOperations does.
func canaryReuseCells(t *testing.T) []canaryReuseCell {
	t.Helper()
	var cells []canaryReuseCell
	for _, op := range secretTouchingOps() {
		cells = append(cells, canaryReuseCell{op: op, name: op.Key + " no-fault"})
		// cachedCallMethods builds a fresh world on a cache miss: in a subtest, so
		// it closes before the next op's.
		var methods []string
		t.Run("calls_"+strings.ReplaceAll(op.Key, " ", "_"), func(t *testing.T) {
			methods = cachedCallMethods(t, op)
		})
		if len(methods) == 0 {
			continue
		}
		targets := []string{methods[0]}
		if last := methods[len(methods)-1]; last != targets[0] {
			targets = append(targets, last)
		}
		for _, m := range targets {
			for _, kind := range []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic} {
				cells = append(cells, canaryReuseCell{
					op:    op,
					fault: &faultstorage.FaultSpec{Method: m, NthCall: 1, Kind: kind, Err: errFaultRowData},
					name:  fmt.Sprintf("%s %s_%s", op.Key, m, kind),
				})
			}
		}
	}
	return cells
}

// canaryReuseEquivEnv set to "all" makes the gate cover every sweep cell instead of
// the no-fault cells plus every fourth faulted one (a manual run).
const canaryReuseEquivEnv = "KEYORIX_CANARY_REUSE_EQUIV"

func canaryReuseSample(cells []canaryReuseCell) []canaryReuseCell {
	if os.Getenv(canaryReuseEquivEnv) == "all" {
		return cells
	}
	var out []canaryReuseCell
	for i, c := range cells {
		if i%4 == 0 || c.fault == nil {
			out = append(out, c)
		}
	}
	return out
}

func canaryFreshBaseline(t *testing.T, cells []canaryReuseCell) []canaryCellVerdict {
	t.Helper()
	out := make([]canaryCellVerdict, len(cells))
	for i, c := range cells {
		// A subtest per cell, so each fresh world closes when its cell ends: the
		// package caps the worlds one test holds open at once.
		t.Run(fmt.Sprintf("fresh_%d", i), func(t *testing.T) {
			out[i] = canaryCellVerdictIn(newFaultWorld(t, nil), c.op, c.fault)
		})
	}
	return out
}

// TestCanaryLeakSweepReuseMatchesFreshWorlds is the gate. See the file comment.
func TestCanaryLeakSweepReuseMatchesFreshWorlds(t *testing.T) {
	if testing.Short() {
		t.Skip("builds fresh worlds per cell; run without -short")
	}
	cells := canaryReuseSample(canaryReuseCells(t))
	baseline := canaryFreshBaseline(t, cells)
	fired := 0
	for i, c := range cells {
		if c.fault != nil && baseline[i].Fired {
			fired++
		}
	}
	skipped := 0
	for _, v := range baseline {
		if v.Skipped {
			skipped++
		}
	}
	if skipped > len(cells)/10 {
		t.Fatalf("%d of %d sampled cells were skipped (Setup or Execute errored) with fresh worlds: the gate would compare empty verdicts", skipped, len(cells))
	}
	if fired == 0 {
		t.Fatal("no sampled faulted cell fired its fault with a fresh world: the gate compares nothing")
	}
	for _, order := range []string{"forward", "reversed"} {
		t.Run(order, func(t *testing.T) {
			rw := buildReusableFaultWorld(t, nil)
			idx := make([]int, len(cells))
			for i := range idx {
				idx[i] = i
			}
			if order == "reversed" {
				slices.Reverse(idx)
			}
			for _, i := range idx {
				rw.resetForReuse(t, nil)
				got := canaryCellVerdictIn(rw, cells[i].op, cells[i].fault)
				if !got.equal(baseline[i]) {
					t.Errorf("%s cell %q: reused %s, fresh %s", order, cells[i].name, got, baseline[i])
				}
			}
		})
	}
	t.Logf("reuse gate: %d canary sweep cells (%d faulted and fired, %d skipped) identical on fresh and reused worlds, forward and reversed", len(cells), fired, skipped)
}

// TestCanaryLeakSweepReuseCatchesPlantedStateLeak is the gate's red proof: a reset
// that leaks one table must make the comparison differ.
func TestCanaryLeakSweepReuseCatchesPlantedStateLeak(t *testing.T) {
	if os.Getenv("KEYORIX_RUN_REDPROOF_TESTS") == "" {
		t.Skip("manual red-proof, skipped by default: set KEYORIX_RUN_REDPROOF_TESTS=1. It plants state leaks, so " +
			"its nested subtests fail by design; look for \"planted state leak correctly detected\".")
	}
	cells := canaryReuseSample(canaryReuseCells(t))
	baseline := canaryFreshBaseline(t, cells)
	probe := buildReusableFaultWorld(t, nil)
	for _, leaked := range []string{"secret_nodes", "secret_versions", "audit_events", "users"} {
		if !probe.db.Migrator().HasTable(leaked) {
			t.Fatalf("plant target table %q does not exist: the plant would be a silent no-op", leaked)
		}
		mismatches := 0
		t.Run("leak "+leaked, func(t *testing.T) {
			leakTableForTest = leaked
			defer func() { leakTableForTest = "" }()
			rw := buildReusableFaultWorld(t, nil)
			for range 2 {
				for i, c := range cells {
					rw.resetForReuse(t, nil)
					if !canaryCellVerdictIn(rw, c.op, c.fault).equal(baseline[i]) {
						mismatches++
					}
				}
			}
		})
		if mismatches == 0 {
			t.Fatalf("planted leak of %s produced no mismatch: the gate does not see that table leak", leaked)
		}
		t.Logf("planted state leak correctly detected: %s: %d mismatches", leaked, mismatches)
	}
}
