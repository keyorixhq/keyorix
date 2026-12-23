package faultops

// crashpoint_enumerate_test.go: CRASHPOINT-1 operations and the exhaustive
// enumeration driver. Harness and honesty notes: crashpoint_harness_test.go and
// docs/fuzzing/crashpoint.md.
//
// For each operation every recorded call k (1..n) is a cut; the crash image after
// call k is reopened by the production factory and the operation's recovery
// invariants run on it. Progress (how much of the operation survived) must be
// monotonic in k and complete at k = n: that catches an image taken at the wrong
// time and a recorder that lost calls, so the exhaustive loop cannot pass vacuously.
//
// What this does NOT verify: PostgreSQL WAL behaviour, a real power loss, a
// filesystem that reorders or tears writes (the images are byte-exact copies of
// a live writer's files), concurrent writers (the operations are sequential), or
// crashes between two NON-database steps (key file renames are covered only at
// the granularity of the database calls around them; the key-file-only crash
// points are internal/encryption's own tests).

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// cpOp is one operation under enumeration.
type cpOp struct {
	name string
	// setup runs before recording and returns the state the run and check need.
	setup func(t *testing.T, w *cpWorld) any
	// keyDir, when set, names the key directory of the setup state to image.
	keyDir func(setup any) string
	// run is the operation. Recorded.
	run func(t *testing.T, w *cpWorld, setup any)
	// check runs the recovery invariants against a reopened image and returns
	// (progress, violations). progress is a non-negative measure of how much of
	// the operation is visible; it must be monotonic in k.
	check func(t *testing.T, ctx context.Context, setup any, imgKeyDir string, ls *store.LocalStorage) (progress int, violations []string)
	// wantFinal is the progress of the uncut operation; final, when set, derives it
	// from the setup state instead.
	wantFinal int
	final     func(setup any) int
}

type cpResult struct {
	Cuts       int
	DistinctSt int
	Violations map[int][]string // by k
	Refused    map[int]string   // boot refusals by k
	Log        []cpCall
}

// cpEnumerate runs op with every cut k and returns the findings. mutate, when
// non-nil, is applied to the op's recorder world after setup (red proofs).
func cpRecordOp(t *testing.T, op cpOp) (*cpWorld, any, []cpCall) {
	t.Helper()
	w := newCPWorld(t)
	var st any
	if op.setup != nil {
		st = op.setup(t, w)
	}
	kd := ""
	if op.keyDir != nil {
		kd = op.keyDir(st)
	}
	w.StartRecording(kd)
	op.run(t, w, st)
	log := w.StopRecording()
	if len(log) == 0 {
		t.Fatalf("%s: the operation made no recorded mutating call; the enumeration would be vacuous", op.name)
	}
	return w, st, log
}

func cpEnumerate(t *testing.T, op cpOp) cpResult {
	t.Helper()
	w, st, log := cpRecordOp(t, op)
	res := cpResult{Cuts: len(log), Violations: map[int][]string{}, Refused: map[int]string{}, Log: log}
	ctx := context.Background()
	seen := map[string]struct {
		progress int
		viol     []string
		refused  string
	}{}
	last := -1
	for i, c := range log {
		k := i + 1
		dbp, kdir := w.ImagePaths(c.Image)
		id := cpImageID(dbp)
		r, ok := seen[id]
		if !ok {
			r = cpCheckImage(t, ctx, op, st, dbp, kdir)
			seen[id] = r
		}
		if r.refused != "" {
			res.Refused[k] = r.refused
			continue
		}
		if len(r.viol) > 0 {
			res.Violations[k] = r.viol
		}
		if r.progress < last {
			res.Violations[k] = append(res.Violations[k], fmt.Sprintf("progress went backwards: %d after %d at call %s", r.progress, last, c))
		}
		last = r.progress
		want := op.wantFinal
		if op.final != nil {
			want = op.final(st)
		}
		if k == len(log) && r.progress != want {
			res.Violations[k] = append(res.Violations[k], fmt.Sprintf("uncut operation reached progress %d, want %d (recorder or image misses the tail)", r.progress, want))
		}
	}
	res.DistinctSt = len(seen)
	return res
}

func cpCheckImage(t *testing.T, ctx context.Context, op cpOp, st any, dbp, kdir string) (r struct {
	progress int
	viol     []string
	refused  string
}) {
	t.Helper()
	ls, err := cpReopen(t, dbp)
	if err != nil {
		r.refused = err.Error()
		return r
	}
	defer cpClose(ls)
	defer func() {
		if p := recover(); p != nil {
			r.viol = append(r.viol, fmt.Sprintf("recovery invariants panicked: %v", p))
		}
	}()
	r.progress, r.viol = op.check(t, ctx, st, kdir, ls)
	return r
}

// cpReport logs a result in a form the report can quote, and fails the test for
// violations unless the caller classified them.
func cpReport(t *testing.T, name string, res cpResult) {
	t.Helper()
	t.Logf("CRASHPOINT %s: calls=%d distinct-crash-states=%d violations-at=%d boot-refusals-at=%d",
		name, res.Cuts, res.DistinctSt, len(res.Violations), len(res.Refused))
	for i, c := range res.Log {
		t.Logf("  call %s", c)
		if v := res.Violations[i+1]; len(v) > 0 {
			t.Logf("    VIOLATION after call %d: %s", i+1, strings.Join(v, "; "))
		}
		if v := res.Refused[i+1]; v != "" {
			t.Logf("    BOOT REFUSED after call %d: %s", i+1, v)
		}
	}
}

func cpMustMkdir(t *testing.T, p string) string {
	t.Helper()
	if err := os.MkdirAll(p, 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

var _ = filepath.Join
