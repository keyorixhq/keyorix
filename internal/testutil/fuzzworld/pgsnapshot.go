package fuzzworld

import (
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// PGSnapshot is a copy of a PostgreSQL fuzz world taken once the world is
// built, so every input can start from exactly that state (FUZZ-DECAY-1).
//
// A world shared by all inputs and reset by a hand-written list keeps
// whatever the list forgets: audit rows, access-review campaigns, sessions,
// secret versions. Checks that read those tables then cost more on every input
// (the audit chain walk re-hashes every row), and a verdict can depend on what
// earlier inputs left behind. PGSnapshot replaces the hand list with one
// derived from the catalog:
//
//   - the table set is every base table of the schema (pg_class), so a model
//     added later is covered without anyone listing it;
//   - every sequence of the schema is put back too, so ids match a freshly
//     built world;
//   - Restore compares a content digest of each table with the baseline,
//     restores only the tables that differ (and every table holding a foreign
//     key to one of them, because their rows are deleted and re-inserted), and
//     repeats until all digests match, so rows a trigger rewrote during the
//     restore (the role_permissions generation counter) are put back as well.
//     It returns an error when the world still differs after the last pass.
//
// What it does not cover: state outside the database (in-memory caches and
// high-water marks of a core, fake engines). Callers rebuild those objects per
// input. Restore must run while no other connection uses the schema.
type PGSnapshot struct {
	db     *gorm.DB
	snap   string              // schema that holds the baseline copies
	tables []string            // every base table, parents before children
	cols   map[string]string   // quoted insertable column list per table
	refBy  map[string][]string // table -> tables with a foreign key to it
	seqs   []pgSeq
	base   map[string]string // baseline content digest per table
	leave  map[string]bool   // LeaveOutForTest
}

type pgSeq struct {
	Name  string
	Last  *int64 // nil until the sequence is first used
	Start int64
}

// RestoreStats says how much one Restore had to do.
type RestoreStats struct {
	Passes int      // digest rounds that found a difference
	Tables []string // tables restored, in order of first restore
}

var pgSnapSeq atomic.Int64

// emptyDigest is what digests reports for a table without rows, the md5 of an empty string.
const emptyDigest = "d41d8cd98f00b204e9800998ecf8427e"

// SnapshotPostgres copies every base table and sequence of db's current
// schema into a new schema "fwsnap_<pid>_<seq>" (the shape JanitorSchemas
// understands, so a killed worker's copy can be swept), dropped again on tb's
// cleanup. Fails tb on any error, and on a foreign-key cycle between two
// different tables (no insert order exists for one).
func SnapshotPostgres(tb testing.TB, db *gorm.DB) *PGSnapshot {
	tb.Helper()
	s := &PGSnapshot{db: db, cols: map[string]string{}, refBy: map[string][]string{}, leave: map[string]bool{}}
	s.snap = fmt.Sprintf("fwsnap_%d_%d", SelfPID(), pgSnapSeq.Add(1))

	var tables []string
	if err := db.Raw(`SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = current_schema() AND c.relkind IN ('r', 'p') AND NOT c.relispartition ORDER BY c.relname`).Scan(&tables).Error; err != nil {
		tb.Fatalf("snapshot: list tables: %v", err)
	}
	if len(tables) == 0 {
		tb.Fatalf("snapshot: the current schema has no tables")
	}
	var fks []struct{ Child, Parent string }
	if err := db.Raw(`SELECT DISTINCT ch.relname AS child, pa.relname AS parent FROM pg_constraint k
		JOIN pg_class ch ON ch.oid = k.conrelid JOIN pg_class pa ON pa.oid = k.confrelid
		JOIN pg_namespace n ON n.oid = ch.relnamespace
		WHERE k.contype = 'f' AND n.nspname = current_schema()`).Scan(&fks).Error; err != nil {
		tb.Fatalf("snapshot: list foreign keys: %v", err)
	}
	order, err := parentsFirst(tables, fks)
	if err != nil {
		tb.Fatalf("snapshot: %v", err)
	}
	s.tables = order
	for _, fk := range fks {
		if fk.Child != fk.Parent {
			s.refBy[fk.Parent] = append(s.refBy[fk.Parent], fk.Child)
		}
	}
	var cols []struct{ Rel, Att string }
	if err := db.Raw(`SELECT c.relname AS rel, a.attname AS att FROM pg_attribute a
		JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = current_schema() AND c.relkind IN ('r', 'p') AND a.attnum > 0
		AND NOT a.attisdropped AND a.attgenerated = '' ORDER BY c.relname, a.attnum`).Scan(&cols).Error; err != nil {
		tb.Fatalf("snapshot: list columns: %v", err)
	}
	for _, c := range cols {
		if s.cols[c.Rel] != "" {
			s.cols[c.Rel] += ", "
		}
		s.cols[c.Rel] += quoteIdent(c.Att)
	}
	if err := db.Raw(`SELECT sequencename AS name, last_value AS last, start_value AS start FROM pg_sequences
		WHERE schemaname = current_schema() ORDER BY sequencename`).Scan(&s.seqs).Error; err != nil {
		tb.Fatalf("snapshot: list sequences: %v", err)
	}

	if err := db.Exec("CREATE SCHEMA ?", clause.Table{Name: s.snap}).Error; err != nil {
		tb.Fatalf("snapshot: create schema %s: %v", s.snap, err)
	}
	tb.Cleanup(func() { _ = db.Exec("DROP SCHEMA IF EXISTS ? CASCADE", clause.Table{Name: s.snap}).Error })
	for _, t := range s.tables {
		stmt := "CREATE TABLE " + quoteIdent(s.snap) + "." + quoteIdent(t) + " AS SELECT " + s.cols[t] + " FROM " + quoteIdent(t) // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- identifiers come from pg_catalog of the test's own schema and are quoted, never fuzzer input
		if err := db.Exec(stmt).Error; err != nil {
			tb.Fatalf("snapshot: copy %s: %v", t, err)
		}
	}
	base, err := s.digests()
	if err != nil {
		tb.Fatalf("snapshot: %v", err)
	}
	s.base = base
	return s
}

// Tables returns every table the snapshot covers, parents first.
func (s *PGSnapshot) Tables() []string { return slices.Clone(s.tables) }

// LeaveOutForTest makes Restore skip table, both its restore and its digest
// check: the planted leak the reset gates use to prove they can go red. Never
// call it from a fuzz target.
func (s *PGSnapshot) LeaveOutForTest(table string) { s.leave[table] = true }

// Diff returns the tables whose content differs from the baseline.
func (s *PGSnapshot) Diff() ([]string, error) {
	cur, err := s.digests()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, t := range s.tables {
		if cur[t] != s.base[t] {
			out = append(out, t)
		}
	}
	return out, nil
}

// restoreMaxPasses bounds the digest rounds of one Restore. One round restores
// what the input changed, a second puts back rows that triggers rewrote during
// the first; a third that still finds a difference means a trigger feeds back
// into a table it fires on, which no number of rounds fixes.
const restoreMaxPasses = 3

// Restore puts every table and sequence back to the snapshot. See PGSnapshot
// for how it decides what to restore.
func (s *PGSnapshot) Restore() (RestoreStats, error) {
	var st RestoreStats
	seen := map[string]bool{}
	for range restoreMaxPasses {
		cur, err := s.digests()
		if err != nil {
			return st, err
		}
		dirty := map[string]bool{}
		for _, t := range s.tables {
			if cur[t] != s.base[t] && !s.leave[t] {
				dirty[t] = true
			}
		}
		if len(dirty) == 0 {
			return st, s.restoreSequences()
		}
		st.Passes++
		// A table referencing a dirty one loses rows when the dirty table is
		// emptied (ON DELETE CASCADE) or blocks the delete; restore it too.
		// One whose current content is empty has nothing to lose or block.
		for changed := true; changed; {
			changed = false
			for t := range dirty {
				for _, ch := range s.refBy[t] {
					if !dirty[ch] && !s.leave[ch] && cur[ch] != emptyDigest {
						dirty[ch], changed = true, true
					}
				}
			}
		}
		var sb strings.Builder
		for _, t := range slices.Backward(s.tables) {
			if dirty[t] && cur[t] != emptyDigest {
				sb.WriteString("DELETE FROM " + quoteIdent(t) + ";\n")
			}
		}
		for _, t := range s.tables {
			if dirty[t] && s.base[t] != emptyDigest {
				// OVERRIDING SYSTEM VALUE puts back the ids of GENERATED ALWAYS
				// identity columns; on other tables Postgres ignores it.
				sb.WriteString("INSERT INTO " + quoteIdent(t) + " (" + s.cols[t] + ") OVERRIDING SYSTEM VALUE SELECT " + s.cols[t] + " FROM " + quoteIdent(s.snap) + "." + quoteIdent(t) + ";\n")
			}
			if dirty[t] && !seen[t] {
				seen[t] = true
				st.Tables = append(st.Tables, t)
			}
		}
		// One round trip: with no arguments pgx sends the batch as one simple
		// Query message, which Postgres runs as a single transaction, so a
		// failure leaves the world as it was before this pass.
		if err := s.db.Exec(sb.String()).Error; err != nil { // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- identifiers come from pg_catalog of the test's own schema and are quoted, never fuzzer input
			return st, fmt.Errorf("restore %v: %w", sortedKeys(dirty), err)
		}
	}
	left, err := s.Diff()
	if err != nil {
		return st, err
	}
	left = slices.DeleteFunc(left, func(t string) bool { return s.leave[t] })
	if len(left) > 0 {
		return st, fmt.Errorf("world still differs from the snapshot after %d restore passes: %v", restoreMaxPasses, left)
	}
	return st, s.restoreSequences()
}

func (s *PGSnapshot) restoreSequences() error {
	if len(s.seqs) == 0 {
		return nil
	}
	parts := make([]string, 0, len(s.seqs))
	for _, q := range s.seqs {
		v, called := q.Start, false
		if q.Last != nil {
			v, called = *q.Last, true
		}
		parts = append(parts, fmt.Sprintf("setval('%s', %d, %t)", strings.ReplaceAll(quoteIdent(q.Name), "'", "''"), v, called))
	}
	return s.db.Exec("SELECT " + strings.Join(parts, ", ")).Error // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- sequence names come from pg_sequences of the test's own schema, quoted and escaped
}

// digests returns a content digest of every table: md5 of its rows' text
// forms in sorted order, so the row order on disk does not matter.
func (s *PGSnapshot) digests() (map[string]string, error) {
	var sb strings.Builder
	for i, t := range s.tables {
		if i > 0 {
			sb.WriteString(" UNION ALL ")
		}
		fmt.Fprintf(&sb, "SELECT %s AS t, md5(coalesce(string_agg(x::text, E'\\n' ORDER BY x::text), '')) AS d FROM %s x",
			quoteLiteral(t), quoteIdent(t))
	}
	var rows []struct{ T, D string }
	if err := s.db.Raw(sb.String()).Scan(&rows).Error; err != nil { // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- identifiers come from pg_catalog of the test's own schema and are quoted, never fuzzer input
		return nil, fmt.Errorf("table digests: %w", err)
	}
	out := make(map[string]string, len(rows))
	for _, r := range rows {
		out[r.T] = r.D
	}
	return out, nil
}

// parentsFirst orders tables so every table comes after the tables it has a
// foreign key to. Self-references are fine (Postgres checks them at the end of
// the statement); a cycle between different tables is an error.
func parentsFirst(tables []string, fks []struct{ Child, Parent string }) ([]string, error) {
	deps := map[string]map[string]bool{}
	for _, fk := range fks {
		if fk.Child == fk.Parent {
			continue
		}
		if deps[fk.Child] == nil {
			deps[fk.Child] = map[string]bool{}
		}
		deps[fk.Child][fk.Parent] = true
	}
	var out []string
	placed := map[string]bool{}
	for len(out) < len(tables) {
		progress := false
		for _, t := range tables {
			if placed[t] {
				continue
			}
			ready := true
			for p := range deps[t] {
				if !placed[p] && slices.Contains(tables, p) {
					ready = false
					break
				}
			}
			if ready {
				placed[t], progress = true, true
				out = append(out, t)
			}
		}
		if !progress {
			var left []string
			for _, t := range tables {
				if !placed[t] {
					left = append(left, t)
				}
			}
			return nil, fmt.Errorf("foreign-key cycle among %v: no insert order exists", left)
		}
	}
	return out, nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func quoteIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

func quoteLiteral(s string) string { return `'` + strings.ReplaceAll(s, `'`, `''`) + `'` }
