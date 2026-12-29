package fuzzworld

import (
	"slices"
	"strings"
	"testing"

	"gorm.io/gorm"
)

// snapFixtureSchema covers what Restore has to get right: a foreign-key chain
// with ON DELETE CASCADE (pc -> pp), a child without cascade (pn -> pp), a
// self-reference (pp.parent_id), a generated column (pg.twice), an identity
// column (pi), and a trigger that writes into another table (inserting into
// plog bumps pctr), which a restore of plog fires again.
var snapFixtureSchema = []string{
	`CREATE TABLE pp (id serial PRIMARY KEY, parent_id int REFERENCES pp(id), v text)`,
	`CREATE TABLE pc (id bigserial PRIMARY KEY, p_id int NOT NULL REFERENCES pp(id) ON DELETE CASCADE, v text)`,
	`CREATE TABLE pn (id serial PRIMARY KEY, p_id int NOT NULL REFERENCES pp(id), v text)`,
	`CREATE TABLE pg (id serial PRIMARY KEY, n int NOT NULL, twice int GENERATED ALWAYS AS (n * 2) STORED)`,
	`CREATE TABLE pi (id int GENERATED ALWAYS AS IDENTITY PRIMARY KEY, v text)`,
	`CREATE TABLE pctr (k text PRIMARY KEY, n int NOT NULL)`,
	`CREATE TABLE plog (id serial PRIMARY KEY, v text)`,
	`CREATE FUNCTION plog_bump() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN UPDATE pctr SET n = n + 1 WHERE k = 'log'; RETURN NEW; END $$`,
	`CREATE TRIGGER plog_bump AFTER INSERT ON plog FOR EACH ROW EXECUTE FUNCTION plog_bump()`,
	`INSERT INTO pctr (k, n) VALUES ('log', 0)`,
	`INSERT INTO pp (v) VALUES ('root')`,
	`INSERT INTO pp (parent_id, v) SELECT id, 'kid' FROM pp`,
	`INSERT INTO pc (p_id, v) SELECT id, 'c' FROM pp`,
	`INSERT INTO pn (p_id, v) SELECT id, 'n' FROM pp`,
	`INSERT INTO pg (n) VALUES (1), (2)`,
	`INSERT INTO pi (v) VALUES ('i')`,
	`INSERT INTO plog (v) VALUES ('l')`,
}

func newSnapFixture(t *testing.T) *gorm.DB {
	t.Helper()
	db := OpenPostgres(t, "fwsnaptest")
	if db == nil {
		t.Skipf("%s not set", PGDSNEnv)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	for _, s := range snapFixtureSchema {
		if err := db.Exec(s).Error; err != nil {
			t.Fatalf("fixture %q: %v", s, err)
		}
	}
	return db
}

func snapExec(t *testing.T, db *gorm.DB, stmts ...string) {
	t.Helper()
	for _, s := range stmts {
		if err := db.Exec(s).Error; err != nil {
			t.Fatalf("%q: %v", s, err)
		}
	}
}

func snapNextID(t *testing.T, db *gorm.DB, insert string) int64 {
	t.Helper()
	var id int64
	if err := db.Raw(insert + " RETURNING id").Scan(&id).Error; err != nil {
		t.Fatalf("%q: %v", insert, err)
	}
	return id
}

// mutateSnapFixture changes every table of the fixture the way an input would:
// inserts, updates, deletes (one cascading), and sequence draws.
func mutateSnapFixture(t *testing.T, db *gorm.DB) {
	t.Helper()
	snapExec(t, db,
		`INSERT INTO pp (parent_id, v) VALUES (1, 'new')`,
		`UPDATE pp SET v = 'renamed' WHERE id = 1`,
		`DELETE FROM pn WHERE p_id = 2`,
		`DELETE FROM pp WHERE id = 2`, // cascades into pc
		`INSERT INTO pc (p_id, v) VALUES (1, 'extra')`,
		`UPDATE pg SET n = 7 WHERE id = 1`,
		`INSERT INTO pi (v) VALUES ('j'), ('k')`,
		`DELETE FROM pi WHERE v = 'i'`,
		`INSERT INTO plog (v) VALUES ('m'), ('n')`,
	)
}

// TestPGSnapshotRestoreMatchesBaseline: after an input changed every table,
// Restore leaves no table differing from the snapshot, and the next id each
// sequence hands out is the one it handed out right after the snapshot, so a
// restored world numbers its rows like a freshly built one.
func TestPGSnapshotRestoreMatchesBaseline(t *testing.T) {
	db := newSnapFixture(t)
	s := SnapshotPostgres(t, db)
	if got, want := s.Tables(), []string{"pctr", "pg", "pi", "plog", "pp", "pc", "pn"}; !slices.Equal(got, want) {
		t.Fatalf("Tables() = %v, want %v (parents first, else by name)", got, want)
	}

	firstPP := snapNextID(t, db, `INSERT INTO pp (v) VALUES ('probe')`)
	firstPI := snapNextID(t, db, `INSERT INTO pi (v) VALUES ('probe')`)
	if _, err := s.Restore(); err != nil {
		t.Fatalf("restore after probe: %v", err)
	}

	mutateSnapFixture(t, db)
	if d, err := s.Diff(); err != nil || len(d) != len(s.Tables()) {
		t.Fatalf("Diff before restore = %v, %v; want every table", d, err)
	}
	st, err := s.Restore()
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if d, err := s.Diff(); err != nil || len(d) != 0 {
		t.Fatalf("Diff after restore = %v, %v; want none", d, err)
	}
	// plog's restore re-fires its trigger and bumps pctr again, so a second
	// pass has to put pctr back.
	if st.Passes != 2 {
		t.Errorf("Passes = %d, want 2 (one for the input, one for the trigger's write)", st.Passes)
	}
	if got := snapNextID(t, db, `INSERT INTO pp (v) VALUES ('probe')`); got != firstPP {
		t.Errorf("pp next id after restore = %d, want %d", got, firstPP)
	}
	if got := snapNextID(t, db, `INSERT INTO pi (v) VALUES ('probe')`); got != firstPI {
		t.Errorf("pi next id after restore = %d, want %d", got, firstPI)
	}
	var twice int
	if err := db.Raw(`SELECT twice FROM pg WHERE id = 1`).Scan(&twice).Error; err != nil || twice != 2 {
		t.Errorf("generated column after restore = %d, %v; want 2", twice, err)
	}
}

// TestPGSnapshotRestoresReferencingTables: dirtying only the parent still
// restores the children whose rows its DELETE cascades away or would block.
func TestPGSnapshotRestoresReferencingTables(t *testing.T) {
	db := newSnapFixture(t)
	s := SnapshotPostgres(t, db)
	snapExec(t, db, `UPDATE pp SET v = 'renamed' WHERE id = 1`)
	st, err := s.Restore()
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	for _, want := range []string{"pp", "pc", "pn"} {
		if !slices.Contains(st.Tables, want) {
			t.Errorf("restored %v, want %s among them", st.Tables, want)
		}
	}
	if d, err := s.Diff(); err != nil || len(d) != 0 {
		t.Fatalf("Diff after restore = %v, %v; want none", d, err)
	}
}

// TestPGSnapshotCleanWorldIsNoop: a world nothing touched costs one digest
// round and no writes.
func TestPGSnapshotCleanWorldIsNoop(t *testing.T) {
	db := newSnapFixture(t)
	s := SnapshotPostgres(t, db)
	st, err := s.Restore()
	if err != nil || st.Passes != 0 || len(st.Tables) != 0 {
		t.Fatalf("Restore on a clean world = %+v, %v; want no passes", st, err)
	}
}

// TestPGSnapshotLeaveOutForTestLeaks: a table left out keeps what the input
// wrote, Diff still reports it, and Restore does not fail on it. This is the
// planted leak the reset gates turn red on.
func TestPGSnapshotLeaveOutForTestLeaks(t *testing.T) {
	db := newSnapFixture(t)
	s := SnapshotPostgres(t, db)
	s.LeaveOutForTest("pi")
	snapExec(t, db, `INSERT INTO pi (v) VALUES ('leak')`, `INSERT INTO pg (n) VALUES (9)`)
	if _, err := s.Restore(); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if d, err := s.Diff(); err != nil || !slices.Equal(d, []string{"pi"}) {
		t.Fatalf("Diff = %v, %v; want [pi]", d, err)
	}
}

// TestPGSnapshotDropsItsSchema: the snapshot's copy schema is gone once the
// test that took it ends, pass or fail.
func TestPGSnapshotDropsItsSchema(t *testing.T) {
	db := newSnapFixture(t)
	var name string
	t.Run("take", func(t *testing.T) {
		name = SnapshotPostgres(t, db).snap
	})
	var n int64
	if err := db.Raw(`SELECT count(*) FROM pg_namespace WHERE nspname = ?`, name).Scan(&n).Error; err != nil || n != 0 {
		t.Fatalf("schema %s after its test ended: count=%d, %v; want dropped", name, n, err)
	}
	if !strings.HasPrefix(name, "fwsnap_") {
		t.Fatalf("snapshot schema %q lacks the janitor prefix fwsnap_", name)
	}
}

func TestParentsFirst(t *testing.T) {
	fk := func(child, parent string) struct{ Child, Parent string } {
		return struct{ Child, Parent string }{child, parent}
	}
	got, err := parentsFirst([]string{"a", "b", "c", "d"}, []struct{ Child, Parent string }{
		fk("a", "b"), fk("b", "c"), fk("d", "d"), fk("a", "outside"),
	})
	if err != nil || !slices.Equal(got, []string{"c", "d", "b", "a"}) {
		t.Fatalf("parentsFirst = %v, %v; want [c d b a]", got, err)
	}
	if _, err := parentsFirst([]string{"a", "b"}, []struct{ Child, Parent string }{fk("a", "b"), fk("b", "a")}); err == nil {
		t.Fatal("parentsFirst on a two-table cycle returned no error")
	}
}
