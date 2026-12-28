package backupfmt

import (
	"slices"
	"strings"
	"testing"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

// rawColumnName keeps identifier-shaped bytes (letters, digits, underscore,
// hyphen, inner space). Callers reach ensureRawColumn only with names from the
// fixed legacyColumns registry, so this is the shape the function must handle.
func rawColumnName(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-', r == ' ':
			return r
		}
		return -1
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > 32 {
		s = strings.TrimSpace(s[:32])
	}
	return s
}

// isSQLiteRowidAlias reports the names SQLite reserves for the implicit rowid
// of every table. The engine refuses ALTER TABLE ... ADD COLUMN for them (for
// any column type), so a refusal is the engine's rule, not a defect of
// ensureRawColumn; the registry never names such a column.
func isSQLiteRowidAlias(column string) bool {
	switch strings.ToLower(column) {
	case "rowid", "oid", "_rowid_":
		return true
	}
	return false
}

func rawTableColumns(t *testing.T, db *gorm.DB, table string) []string {
	t.Helper()
	var names []string
	if err := db.Raw("SELECT name FROM pragma_table_info(?)", table).Scan(&names).Error; err != nil {
		t.Fatalf("read columns of %s: %v", table, err)
	}
	slices.Sort(names)
	return names
}

// FuzzEnsureRawColumnShape pins ensureRawColumn to its contract on SQLite.
// Refined by hand from sast-emit tuple sec0ef1eb9 (sql-built).
//
// Oracle: for any identifier-shaped column name that is not already present, one
// call leaves the table with exactly its old columns plus the requested name,
// leaves an unrelated table and the table count untouched, and a second call
// changes nothing. A refusal of a well-formed name is also a failure, except for
// SQLite's reserved rowid aliases (rowid, oid, _rowid_), which the engine refuses
// and which must then leave the table unchanged.
//
// Not proven: other dialects, and names outside the registry's identifier shape.
func FuzzEnsureRawColumnShape(f *testing.F) {
	f.Add("legacy_col", byte(0)) // plain name: added (positive control)
	f.Add("legacy col", byte(1)) // inner space
	f.Add("order", byte(2))      // reserved word
	f.Add("select", byte(0))     // reserved word
	f.Add("a-b", byte(1))        // hyphen
	f.Add("col_1", byte(2))      // digit and underscore
	f.Add("x TEXT", byte(0))     // name that reads like a type clause
	f.Add("oid", byte(2))        // SQLite rowid alias: the engine refuses it, table must stay unchanged
	f.Add("RowID", byte(1))      // rowid alias, case-insensitive
	f.Add("_rowid_", byte(0))    // rowid alias

	types := []string{"TEXT", "INTEGER", "BLOB"}
	f.Fuzz(func(t *testing.T, column string, ty byte) {
		column = rawColumnName(column)
		if column == "" || strings.EqualFold(column, "id") || strings.EqualFold(column, "payload") {
			t.Skip()
		}
		db, err := gorm.Open(sqlite.Open("file::memory:"), &gorm.Config{})
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		sqlDB, err := db.DB()
		if err != nil {
			t.Fatalf("sql db: %v", err)
		}
		sqlDB.SetMaxOpenConns(1)
		defer func() { _ = sqlDB.Close() }()
		for _, stmt := range []string{
			`CREATE TABLE "legacy_t" ("id" INTEGER, "payload" TEXT)`,
			`CREATE TABLE "sentinel_t" ("keep" TEXT)`,
		} {
			if err := db.Exec(stmt).Error; err != nil {
				t.Fatalf("fixture: %v", err)
			}
		}

		sqlType := types[int(ty)%len(types)]
		if err := ensureRawColumn(db, "legacy_t", column, sqlType); err != nil {
			if isSQLiteRowidAlias(column) {
				// The engine's reserved name: the refusal must fail closed, leaving the table as it was.
				if got := rawTableColumns(t, db, "legacy_t"); !slices.Equal(got, []string{"id", "payload"}) {
					t.Fatalf("ensureRawColumn refused rowid alias %q but changed columns to %q", column, got)
				}
				return
			}
			t.Fatalf("ensureRawColumn refused a well-formed column name (len %d): %v", len(column), err)
		}
		want := []string{"id", "payload", column}
		slices.Sort(want)
		if got := rawTableColumns(t, db, "legacy_t"); !slices.Equal(got, want) {
			t.Fatalf("ensureRawColumn left columns %q, want %q", got, want)
		}
		if got := rawTableColumns(t, db, "sentinel_t"); !slices.Equal(got, []string{"keep"}) {
			t.Fatalf("ensureRawColumn changed an unrelated table: %q", got)
		}
		var tables int64
		if err := db.Raw("SELECT count(*) FROM sqlite_master WHERE type = 'table'").Scan(&tables).Error; err != nil || tables != 2 {
			t.Fatalf("ensureRawColumn changed the table count: %d (err %v), want 2", tables, err)
		}
		if err := ensureRawColumn(db, "legacy_t", column, sqlType); err != nil {
			t.Fatalf("ensureRawColumn is not idempotent: %v", err)
		}
		if got := rawTableColumns(t, db, "legacy_t"); !slices.Equal(got, want) {
			t.Fatalf("second ensureRawColumn changed columns to %q, want %q", got, want)
		}
	})
}
