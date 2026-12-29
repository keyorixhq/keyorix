package http

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"

	"gorm.io/gorm"
)

// worldRowCounts is a world's trace for the rebuild gates: the row count of
// every table in the database (SQLite) or the connection's schema (PostgreSQL).
// A world that kept anything from an earlier one differs from a fresh build in
// at least the append-only tables (audit_events, secret_versions, ...).
func worldRowCounts(tb testing.TB, db *gorm.DB) map[string]int64 {
	tb.Helper()
	var tables []string
	q := "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
	if db.Name() != "sqlite" {
		q = "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'"
	}
	if err := db.Raw(q).Scan(&tables).Error; err != nil {
		tb.Fatalf("list tables: %v", err)
	}
	out := make(map[string]int64, len(tables))
	for _, name := range tables {
		var n int64
		if err := db.Raw(`SELECT count(*) FROM "` + name + `"`).Scan(&n).Error; err != nil { // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- name comes from the test database's own catalog, never from fuzzer input
			tb.Fatalf("count %s: %v", name, err)
		}
		out[name] = n
	}
	return out
}

func rowCountDiffs(got, want map[string]int64) []string {
	var d []string
	for name, n := range want {
		if got[name] != n {
			d = append(d, fmt.Sprintf("%s: %d, fresh world %d", name, got[name], n))
		}
	}
	for name := range got {
		if _, ok := want[name]; !ok {
			d = append(d, name+": not in a fresh world")
		}
	}
	slices.Sort(d)
	return d
}

func TestRebuiltWorldReplacesEveryKAndRunsCleanups(t *testing.T) {
	var order []string
	builds := 0
	var dirs []string
	r := &rebuiltWorld[int]{every: 3, build: func(tb testing.TB) int {
		builds++
		n := builds
		dirs = append(dirs, tb.TempDir())
		tb.Cleanup(func() { order = append(order, fmt.Sprintf("w%d-first", n)) })
		tb.Cleanup(func() { order = append(order, fmt.Sprintf("w%d-second", n)) })
		return n
	}}
	var got []int
	for range 7 {
		got = append(got, r.get(t))
	}
	if want := []int{1, 1, 1, 2, 2, 2, 3}; !slices.Equal(got, want) {
		t.Fatalf("worlds handed out = %v, want %v", got, want)
	}
	if want := []string{"w1-second", "w1-first", "w2-second", "w2-first"}; !slices.Equal(order, want) {
		t.Fatalf("cleanups after two replacements = %v, want %v (each world's own, last first)", order, want)
	}
	if _, err := os.Stat(dirs[0]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retired world's temp dir %s still exists (stat err %v)", dirs[0], err)
	}
	if _, err := os.Stat(dirs[2]); err != nil {
		t.Fatalf("current world's temp dir: %v", err)
	}
	r.close(t)
	if len(order) != 6 {
		t.Fatalf("close ran %d cleanups in total, want 6: %v", len(order), order)
	}
	if _, err := os.Stat(dirs[2]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("closed world's temp dir %s still exists (stat err %v)", dirs[2], err)
	}
}

func TestRebuiltWorldFailedBuildRunsItsCleanups(t *testing.T) {
	cleaned := false
	fail := true
	r := &rebuiltWorld[int]{every: 1, build: func(tb testing.TB) int {
		tb.Cleanup(func() { cleaned = true })
		if fail {
			panic("build failed")
		}
		return 1
	}}
	func() {
		defer func() { _ = recover() }()
		r.get(t)
	}()
	if !cleaned {
		t.Fatal("a build that failed left its registered cleanups unrun")
	}
	fail = false
	if got := r.get(t); got != 1 {
		t.Fatalf("after a failed build, get = %d, want a new world", got)
	}
	r.close(t)
}

// rebuildGate replaces a used world through rebuiltWorld[build] and compares
// the new world with one from fresh: same rows in every table (nothing carried
// over) and the retired world's pool closed (nothing reaches it). use writes
// rows the way an input does; dbsOf lists a world's databases.
func rebuildGate[W any](t *testing.T, build, fresh func(testing.TB) W, use func(testing.TB, W), dbsOf func(W) []*gorm.DB) []string {
	t.Helper()
	r := &rebuiltWorld[W]{every: 1, build: build}
	defer r.close(t)
	old := r.get(t)
	use(t, old)
	rebuilt := r.get(t)
	ref := fresh(t)
	var diffs []string
	oldDBs, freshDBs, refDBs := dbsOf(old), dbsOf(rebuilt), dbsOf(ref)
	for i := range refDBs {
		for _, d := range rowCountDiffs(worldRowCounts(t, freshDBs[i]), worldRowCounts(t, refDBs[i])) {
			diffs = append(diffs, fmt.Sprintf("db%d %s", i, d))
		}
		if oldDBs[i] != freshDBs[i] && oldDBs[i].Exec("SELECT 1").Error == nil {
			diffs = append(diffs, fmt.Sprintf("db%d: the retired world's pool is still open", i))
		}
	}
	return diffs
}

func parityGateUse(tb testing.TB, w *parityWorld) {
	if _, err := w.c.RotateSecret(context.Background(), w.secA.id, []byte("gate-rotated"), w.adminID, "rebuild-gate"); err != nil {
		tb.Fatalf("rotate: %v", err)
	}
}

func parityGateDBs(w *parityWorld) []*gorm.DB { return []*gorm.DB{w.db} }

func TestParityRebuildGivesFreshWorld(t *testing.T) {
	if d := rebuildGate(t, buildParityWorld, buildParityWorld, parityGateUse, parityGateDBs); len(d) > 0 {
		t.Fatalf("a rebuilt parity world differs from a fresh one:\n%v", d)
	}
}

// TestParityRebuildPlantedLeakTurnsGateRed plants the carryover the rebuild
// removes (the "rebuild" hands back the used world) and requires the gate to
// see it.
func TestParityRebuildPlantedLeakTurnsGateRed(t *testing.T) {
	var kept *parityWorld
	leaky := func(testing.TB) *parityWorld {
		if kept == nil {
			kept = buildParityWorld(t) // owned by the test, so a "rebuild" cannot close it
		}
		return kept
	}
	if d := rebuildGate(t, leaky, buildParityWorld, parityGateUse, parityGateDBs); len(d) == 0 {
		t.Fatal("the gate passed a rebuild that kept the used world")
	}
}

func clGateBuild(tb testing.TB) []*clWorld {
	ws := []*clWorld{buildLinearizabilityWorldSQLite(tb)}
	if pg := buildLinearizabilityWorldPostgres(tb); pg != nil {
		ws = append(ws, pg)
	}
	return ws
}

func clGateUse(tb testing.TB, ws []*clWorld) {
	for _, w := range ws {
		if _, err := w.c.RotateSecret(context.Background(), w.secretIDs[0], []byte("gate-rotated"), w.adminID, "rebuild-gate"); err != nil {
			tb.Fatalf("[%s] rotate: %v", w.backend, err)
		}
		cpFixtureFor(tb, w)
	}
}

func clGateDBs(ws []*clWorld) []*gorm.DB {
	out := make([]*gorm.DB, len(ws))
	for i, w := range ws {
		out[i] = w.db
	}
	return out
}

func TestLinearizableRebuildGivesFreshWorld(t *testing.T) {
	r := &rebuiltWorld[[]*clWorld]{every: 1, build: clGateBuild}
	old := r.get(t)
	clGateUse(t, old)
	r.close(t)
	for _, w := range old {
		if _, ok := cpFixtures.Load(w); ok {
			t.Fatalf("[%s] a retired world is still reachable from cpFixtures", w.backend)
		}
	}
	if d := rebuildGate(t, clGateBuild, clGateBuild, clGateUse, clGateDBs); len(d) > 0 {
		t.Fatalf("a rebuilt linearizability world differs from a fresh one:\n%v", d)
	}
}

func TestLinearizableRebuildPlantedLeakTurnsGateRed(t *testing.T) {
	var kept []*clWorld
	leaky := func(testing.TB) []*clWorld {
		if kept == nil {
			kept = clGateBuild(t) // owned by the test, so a "rebuild" cannot close it
		}
		return kept
	}
	if d := rebuildGate(t, leaky, clGateBuild, clGateUse, clGateDBs); len(d) == 0 {
		t.Fatal("the gate passed a rebuild that kept the used world")
	}
}
