package core

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// schedRecTB records what the schedule oracles report (every Fatal, Error and
// require failure) instead of failing the test, so two worlds can be compared
// verdict for verdict. FailNow and Fatal end the program's goroutine, as they
// do for a real *testing.T.
type schedRecTB struct {
	testing.TB
	mu   sync.Mutex
	msgs []string
}

func (r *schedRecTB) add(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.msgs = append(r.msgs, s)
}
func (r *schedRecTB) Helper()                           {}
func (r *schedRecTB) Logf(string, ...any)               {} // settle/backfill chatter varies run to run
func (r *schedRecTB) Log(...any)                        {}
func (r *schedRecTB) Errorf(format string, args ...any) { r.add(fmt.Sprintf(format, args...)) }
func (r *schedRecTB) Error(args ...any)                 { r.add(fmt.Sprint(args...)) }
func (r *schedRecTB) Fail()                             { r.add("Fail()") }
func (r *schedRecTB) FailNow()                          { runtime.Goexit() }
func (r *schedRecTB) Fatalf(format string, args ...any) {
	r.add(fmt.Sprintf(format, args...))
	runtime.Goexit()
}
func (r *schedRecTB) Fatal(args ...any) {
	r.add(fmt.Sprint(args...))
	runtime.Goexit()
}

// schedGateCorpus is the fuzz seeds plus a deterministic spread over every
// domain, happens-before on and off, and two to four ops, with random bytes for
// the op kinds, arguments and delays.
func schedGateCorpus() [][]byte {
	corpus := slices.Clone(schedSeeds)
	rng := rand.New(rand.NewSource(20261227))
	for domain := range byte(dmCount) {
		for hb := range byte(2) {
			for n := range byte(3) {
				in := make([]byte, 16)
				rng.Read(in)
				in[0], in[1], in[2] = domain, n, hb
				corpus = append(corpus, in)
			}
		}
	}
	return thinGateCorpus(corpus, len(schedSeeds))
}

// schedSeededState is what a verdict cannot show: the world as the fixture
// left it, before the (nondeterministic) concurrent schedule runs. Row counts
// of every table, the audit rows by type, and the ids bootstrap handed out;
// a world that kept anything from an earlier input differs here.
func schedSeededState(w *schedWorld) string {
	var tables []string
	if err := w.db.Raw("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name").Scan(&tables).Error; err != nil {
		return "list tables: " + err.Error()
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "admin=%d project=%d env=%d viewer=%d", w.adminID, w.projID, w.envID, w.viewer)
	for _, tbl := range tables {
		var n int64
		if err := w.db.Raw("SELECT COUNT(*) FROM `" + tbl + "`").Scan(&n).Error; err != nil {
			return "count " + tbl + ": " + err.Error()
		}
		fmt.Fprintf(&sb, " %s=%d", tbl, n)
	}
	type typeCount struct {
		EventType string
		N         int64
	}
	var tc []typeCount
	if err := w.db.Raw("SELECT event_type, COUNT(*) AS n FROM audit_events GROUP BY event_type ORDER BY event_type").Scan(&tc).Error; err != nil {
		return "audit types: " + err.Error()
	}
	for _, c := range tc {
		fmt.Fprintf(&sb, " audit[%s]=%d", c.EventType, c.N)
	}
	return sb.String()
}

// schedOutcomes runs every program on a world from mk and returns, per program,
// the oracle failures it recorded (none is the expected verdict), any panic of
// the fixture, and the seeded-world snapshot. Each world is closed afterwards,
// as the fuzz target does.
func schedOutcomes(t *testing.T, mk func() *schedWorld, corpus [][]byte, closeWorlds bool) []string {
	t.Helper()
	out := make([]string, len(corpus))
	for i, in := range corpus {
		prog := decodeProgram(in)
		w := mk()
		rec := &schedRecTB{TB: t}
		var state, panicked string
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer func() {
				if r := recover(); r != nil {
					panicked = fmt.Sprint(r)
				}
			}()
			w.seedFixture(context.Background(), prog)
			state = schedSeededState(w)
			runChecked(rec, w, prog)
		}()
		select {
		case <-done:
		case <-time.After(60 * time.Second):
			t.Fatalf("program %d did not finish in 60s: %v", i, in)
		}
		out[i] = fmt.Sprintf("fail=%q panic=%q seeded: %s", strings.Join(rec.msgs, " | "), panicked, state)
		if closeWorlds {
			_ = w.st.Close()
		}
	}
	return out
}

func schedDiffs(want, got []string) []int {
	var d []int
	for i := range want {
		if want[i] != got[i] {
			d = append(d, i)
		}
	}
	return d
}

var (
	schedFreshOnce sync.Once
	schedFreshOut  []string
)

// schedFreshOutcomes is the from-scratch reference for the gate corpus; the
// gate tests share one run (the corpus is deterministic).
func schedFreshOutcomes(t *testing.T, corpus [][]byte) []string {
	t.Helper()
	schedFreshOnce.Do(func() {
		schedFreshOut = schedOutcomes(t, func() *schedWorld { return newSQLiteWorld(t) }, corpus, true)
	})
	if schedFreshOut == nil {
		t.Fatalf("fresh reference run failed in an earlier test")
	}
	return schedFreshOut
}

// TestSchedTemplateEquivalence: every program ends with the identical oracle
// verdict and the identical seeded world on a world built from scratch and on
// one restored from the per-worker template, in corpus order and in reverse.
// The concurrent part's own results are nondeterministic by design (the oracles
// accept every serial order), so the comparison is the verdict plus the
// deterministic state around it.
func TestSchedTemplateEquivalence(t *testing.T) {
	corpus := schedGateCorpus()
	fresh := schedFreshOutcomes(t, corpus)
	for i, o := range fresh {
		if !strings.HasPrefix(o, `fail="" panic="" `) {
			t.Fatalf("fresh world already fails the oracles on program %d (%v): %s", i, corpus[i], o)
		}
	}
	tpl := newSchedTemplate(t)
	fwd := schedOutcomes(t, func() *schedWorld { return tpl.newWorld(t) }, corpus, true)
	if d := schedDiffs(fresh, fwd); len(d) > 0 {
		t.Fatalf("template restore diverges from a fresh build (forward) on %d/%d programs, first %d (%v):\nfresh:    %s\nrestored: %s", len(d), len(corpus), d[0], corpus[d[0]], fresh[d[0]], fwd[d[0]])
	}
	rev := slices.Clone(corpus)
	slices.Reverse(rev)
	revOut := schedOutcomes(t, func() *schedWorld { return tpl.newWorld(t) }, rev, true)
	slices.Reverse(revOut)
	if d := schedDiffs(fresh, revOut); len(d) > 0 {
		t.Fatalf("template restore diverges from a fresh build (reversed) on %d/%d programs, first %d (%v)", len(d), len(corpus), d[0], corpus[d[0]])
	}
}

// TestSchedTemplateEquivalence_PlantedLeak proves the gate can fail: one world
// shared across programs (no restore), so fixtures, roles and audit rows pile
// up, must be reported as diverging.
func TestSchedTemplateEquivalence_PlantedLeak(t *testing.T) {
	corpus := schedGateCorpus()
	fresh := schedFreshOutcomes(t, corpus)
	tpl := newSchedTemplate(t)
	shared := tpl.newWorld(t)
	defer func() { _ = shared.st.Close() }()
	leaky := schedOutcomes(t, func() *schedWorld { return shared }, corpus, false)
	d := schedDiffs(fresh, leaky)
	if len(d) == 0 {
		t.Fatalf("planted leak (one world shared across programs) was NOT detected: the gate is vacuous")
	}
	t.Logf("planted leak detected on %d/%d programs", len(d), len(corpus))
}

// TestSchedTemplateEquivalence_DirtyTemplate is the second red check: a
// template whose image was captured AFTER a fixture was seeded (extra users,
// secrets and audit rows in it) must be reported as diverging.
func TestSchedTemplateEquivalence_DirtyTemplate(t *testing.T) {
	corpus := schedGateCorpus()
	fresh := schedFreshOutcomes(t, corpus)
	used := newSQLiteWorld(t)
	used.seedFixture(context.Background(), decodeProgram(schedSeeds[2]))
	path := filepath.Join(t.TempDir(), "dirty.db")
	if err := used.db.Exec("VACUUM INTO ?", path).Error; err != nil {
		t.Fatalf("VACUUM INTO: %v", err)
	}
	image, err := os.ReadFile(path) // #nosec G304 -- path is under t.TempDir()
	if err != nil {
		t.Fatalf("read image: %v", err)
	}
	_ = used.st.Close()
	dirty := &schedTemplate{image: image, adminID: used.adminID, projID: used.projID, envID: used.envID, vw: used.viewer}
	got := schedOutcomes(t, func() *schedWorld { return dirty.newWorld(t) }, corpus, true)
	d := schedDiffs(fresh, got)
	if len(d) == 0 {
		t.Fatalf("dirty template (a seeded fixture in the image) was NOT detected: the gate is vacuous")
	}
	t.Logf("dirty template detected on %d/%d programs", len(d), len(corpus))
}

// settledGoroutines returns the goroutine count once it has stopped falling
// (timers and flushers of a closed world wind down on their own schedule).
func settledGoroutines() int {
	prev := runtime.NumGoroutine()
	for range 50 {
		time.Sleep(100 * time.Millisecond)
		n := runtime.NumGoroutine()
		if n >= prev {
			return n
		}
		prev = n
	}
	return prev
}

// TestSchedTemplateNoGoroutineGrowth: running the corpus on restored worlds,
// each closed the way the fuzz target closes it, leaves no goroutines behind
// (a leak would pile up over the millions of inputs of a fuzz run).
func TestSchedTemplateNoGoroutineGrowth(t *testing.T) {
	before, after := schedGoroutineGrowth(t, true)
	if after > before+3 {
		buf := make([]byte, 1<<20)
		buf = buf[:runtime.Stack(buf, true)]
		t.Fatalf("goroutines grew from %d to %d over restored worlds:\n%s", before, after, buf)
	}
	t.Logf("goroutines before=%d after=%d", before, after)
}

// TestSchedTemplateNoGoroutineGrowth_PlantedLeak is the red check of the one
// above: the same run with the worlds NOT closed must show the growth.
func TestSchedTemplateNoGoroutineGrowth_PlantedLeak(t *testing.T) {
	before, after := schedGoroutineGrowth(t, false)
	if after <= before+3 {
		t.Fatalf("worlds left open grew goroutines only from %d to %d: the growth check cannot see a leak", before, after)
	}
	t.Logf("unclosed worlds: goroutines %d -> %d", before, after)
}

func schedGoroutineGrowth(t *testing.T, closeWorlds bool) (before, after int) {
	t.Helper()
	corpus := schedGateCorpus()
	tpl := newSchedTemplate(t)
	// Warm up once so one-time process goroutines (i18n, sqlite) are in the base.
	schedOutcomes(t, func() *schedWorld { return tpl.newWorld(t) }, corpus[:3], true)
	before = settledGoroutines()
	schedOutcomes(t, func() *schedWorld { return tpl.newWorld(t) }, corpus, closeWorlds)
	return before, settledGoroutines()
}
