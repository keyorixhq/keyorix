package fuzzworld

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"gorm.io/gorm"
)

// resetEqTables is the Reset list of the equivalence fixture, dependent-first:
// rc -> rb -> ra by FK, ri is a standalone identity table. rx references ra but
// is deliberately NOT listed (TRUNCATE ... CASCADE empties it, a plain DELETE of
// ra would not).
var resetEqTables = []string{"rc", "rb", "ra", "ri"}

// resetEqAll is every table of the fixture, listed or not.
var resetEqAll = []string{"ra", "rb", "rc", "ri", "rx"}

var resetEqSchema = []string{
	`CREATE TABLE ra (id serial PRIMARY KEY, v text)`,
	`CREATE TABLE rb (id serial PRIMARY KEY, a_id int NOT NULL REFERENCES ra(id))`,
	`CREATE TABLE rc (id bigserial PRIMARY KEY, b_id int NOT NULL REFERENCES rb(id))`,
	`CREATE TABLE ri (id int GENERATED ALWAYS AS IDENTITY PRIMARY KEY, v text)`,
	`CREATE TABLE rx (id serial PRIMARY KEY, a_id int NOT NULL REFERENCES ra(id))`,
}

func newResetEqWorld(t *testing.T, prefix string) *World {
	t.Helper()
	db := OpenPostgres(t, prefix)
	if db == nil {
		t.Skipf("%s not set", PGDSNEnv)
	}
	for _, s := range resetEqSchema {
		if err := db.Exec(s).Error; err != nil {
			t.Fatalf("schema %q: %v", s, err)
		}
	}
	return &World{Backend: BackendPostgres, DB: db}
}

// resetEqFill puts rows in the fixture's tables; withUnlisted also fills rx.
func resetEqFill(t *testing.T, db *gorm.DB, withUnlisted bool) {
	t.Helper()
	stmts := []string{
		`INSERT INTO ra (v) VALUES ('a'), ('b')`,
		`INSERT INTO rb (a_id) SELECT id FROM ra`,
		`INSERT INTO rc (b_id) SELECT id FROM rb`,
		`INSERT INTO ri (v) VALUES ('i'), ('j'), ('k')`,
	}
	if withUnlisted {
		stmts = append(stmts, `INSERT INTO rx (a_id) SELECT id FROM ra`)
	}
	for _, s := range stmts {
		if err := db.Exec(s).Error; err != nil {
			t.Fatalf("fill %q: %v", s, err)
		}
	}
}

// resetEqObserve returns the row count of every fixture table plus the id the
// next insert into each table would receive (nextval): the observable state a
// reset leaves. nextval advances the sequences, so a world is observed exactly
// once, and both worlds of a comparison are observed the same number of times.
func resetEqObserve(t *testing.T, db *gorm.DB) map[string]int64 {
	t.Helper()
	out := map[string]int64{}
	for _, tbl := range resetEqAll {
		var n int64
		if err := db.Table(tbl).Count(&n).Error; err != nil {
			t.Fatalf("count %s: %v", tbl, err)
		}
		out["rows."+tbl] = n
	}
	probes := map[string]string{
		"next.ra": `SELECT nextval(pg_get_serial_sequence('ra', 'id'))`,
		"next.rb": `SELECT nextval(pg_get_serial_sequence('rb', 'id'))`,
		"next.rc": `SELECT nextval(pg_get_serial_sequence('rc', 'id'))`,
		"next.ri": `SELECT nextval(pg_get_serial_sequence('ri', 'id'))`,
		"next.rx": `SELECT nextval(pg_get_serial_sequence('rx', 'id'))`,
	}
	for k, q := range probes {
		var v int64
		if err := db.Raw(q).Scan(&v).Error; err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		out[k] = v
	}
	return out
}

func resetEqCompare(t *testing.T, got, want map[string]int64) {
	t.Helper()
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var diffs []string
	for _, k := range keys {
		if got[k] != want[k] {
			diffs = append(diffs, fmt.Sprintf("%s: Reset=%d TRUNCATE=%d", k, got[k], want[k]))
		}
	}
	if len(diffs) > 0 {
		t.Errorf("state after Reset differs from TRUNCATE ... CASCADE: %s", strings.Join(diffs, "; "))
	}
}

// TestResetPG_SameStateAsTruncateCascade fills every table of a fixture in two
// identical schemas, resets one with World.Reset and the other with the
// TRUNCATE ... CASCADE statement Reset used to issue, and requires the same
// observable state: every table empty (the unlisted child included, via the
// fallback) and the identity / serial sequences at the same point (neither
// statement restarts them; RESTART IDENTITY would, and is not what is compared).
func TestResetPG_SameStateAsTruncateCascade(t *testing.T) {
	for _, tc := range []struct {
		name         string
		withUnlisted bool
		wantFallback int64
	}{
		{"listed tables only", false, 0},
		{"unlisted child holds rows", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := newResetEqWorld(t, "fwreseq_a")
			ref := newResetEqWorld(t, "fwreseq_b")
			resetEqFill(t, got.DB, tc.withUnlisted)
			resetEqFill(t, ref.DB, tc.withUnlisted)

			if err := got.Reset(resetEqTables); err != nil {
				t.Fatalf("Reset: %v", err)
			}
			if err := ref.pgTruncate(resetEqTables); err != nil {
				t.Fatalf("reference TRUNCATE: %v", err)
			}

			g, r := resetEqObserve(t, got.DB), resetEqObserve(t, ref.DB)
			for _, tbl := range resetEqAll {
				if g["rows."+tbl] != 0 {
					t.Errorf("table %s holds %d rows after Reset", tbl, g["rows."+tbl])
				}
			}
			resetEqCompare(t, g, r)
			if n := got.ResetFallbacks(); n != tc.wantFallback {
				t.Errorf("ResetFallbacks = %d, want %d", n, tc.wantFallback)
			}
		})
	}
}

// TestResetPG_RepeatedResetsAcrossTruncatePeriod runs more resets than one
// pgTruncateEvery period, refilling before each, and checks the world is empty
// after every one (DELETE resets and the periodic TRUNCATE alike) with no fallback.
func TestResetPG_RepeatedResetsAcrossTruncatePeriod(t *testing.T) {
	w := newResetEqWorld(t, "fwreseq_loop")
	for i := range pgTruncateEvery + 5 {
		resetEqFill(t, w.DB, false)
		if err := w.Reset(resetEqTables); err != nil {
			t.Fatalf("reset %d: %v", i, err)
		}
		for _, tbl := range resetEqTables {
			var n int64
			if err := w.DB.Table(tbl).Count(&n).Error; err != nil || n != 0 {
				t.Fatalf("reset %d: table %s has %d rows (err %v)", i, tbl, n, err)
			}
		}
	}
	if n := w.ResetFallbacks(); n != 0 {
		t.Errorf("ResetFallbacks = %d, want 0", n)
	}
}
