// Run with: go test ./scripts/migrate/migratecheck (no build tag: the default
// test target runs these, #5068).

package main

import (
	"sort"
	"testing"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

// rowsOf renders every row of table t the way table-sums does.
func rowsOf(gdb *gorm.DB, t string) []string {
	var lines []string
	walkRows(gdb, t, 0, func(l string) { lines = append(lines, l) })
	sort.Strings(lines)
	return lines
}

func equalLines(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// fixtureDB makes a table whose only difference between two calls is the
// cache_epoch value, the shape of a source whose DEK sweep raised the stamp and
// a restored copy that starts it at 0 (#4923).
func fixtureDB(t *testing.T, name, table string, epoch int) *gorm.DB {
	t.Helper()
	gdb := sqlitetest.Open(t, name)
	if err := gdb.Exec("CREATE TABLE " + table + " (id INTEGER PRIMARY KEY, encrypted_value BLOB, cache_epoch INTEGER NOT NULL DEFAULT 0)").Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Exec("INSERT INTO "+table+" (id, encrypted_value, cache_epoch) VALUES (1, x'0102', ?)", epoch).Error; err != nil {
		t.Fatal(err)
	}
	return gdb
}

func TestDeliberateColumns_CacheEpochStampsAreNotCompared(t *testing.T) {
	for _, table := range []string{"secret_nodes", "secret_versions"} {
		t.Run(table, func(t *testing.T) {
			src := fixtureDB(t, "mc_src_"+table, table, 1)
			dst := fixtureDB(t, "mc_dst_"+table, table, 0)
			if !equalLines(rowsOf(src, table), rowsOf(dst, table)) {
				t.Fatalf("%s.cache_epoch alone differs, yet the rows compare unequal", table)
			}
		})
	}
}

func TestDeliberateColumns_StrictComparesCacheEpoch(t *testing.T) {
	old := strict
	strict = true
	t.Cleanup(func() { strict = old })
	src := fixtureDB(t, "mc_src_strict", "secret_versions", 1)
	dst := fixtureDB(t, "mc_dst_strict", "secret_versions", 0)
	if equalLines(rowsOf(src, "secret_versions"), rowsOf(dst, "secret_versions")) {
		t.Fatal("--strict must still see secret_versions.cache_epoch")
	}
}

// TestRowsOf_SQLiteAndPostgresRenderTheSame is the reason the tool exists: the
// same logical row, read back from a SQLite file and from PostgreSQL, renders to
// the same line (bool vs 0/1, timestamp zone and precision, bytea vs BLOB, NULL).
// It needs a database from KEYORIX_TEST_PG_DSN (kpg dsn <name>) and skips
// without one.
func TestRowsOf_SQLiteAndPostgresRenderTheSame(t *testing.T) {
	pg := fuzzworld.OpenPostgres(t, "mc_parity")
	if pg == nil {
		t.Skip(fuzzworld.PGDSNEnv + " not set")
	}
	lite := sqlitetest.Open(t, "mc_parity_sqlite")
	const table = "parity_rows"
	if err := lite.Exec("CREATE TABLE " + table + " (id INTEGER PRIMARY KEY, flag NUMERIC NOT NULL, at DATETIME, blob BLOB, txt TEXT, n INTEGER, gone TEXT)").Error; err != nil {
		t.Fatal(err)
	}
	if err := pg.Exec("CREATE TABLE " + table + " (id BIGINT PRIMARY KEY, flag BOOLEAN NOT NULL, at TIMESTAMPTZ, blob BYTEA, txt TEXT, n BIGINT, gone TEXT)").Error; err != nil {
		t.Fatal(err)
	}
	if err := lite.Exec("INSERT INTO " + table + " (id, flag, at, blob, txt, n, gone) VALUES (1, 1, '2026-01-02 03:04:05.123456+00:00', x'00ff10', 'héllo', 42, NULL)").Error; err != nil {
		t.Fatal(err)
	}
	if err := pg.Exec("INSERT INTO " + table + " (id, flag, at, blob, txt, n, gone) VALUES (1, TRUE, '2026-01-02 03:04:05.123456+00', '\\x00ff10', 'héllo', 42, NULL)").Error; err != nil {
		t.Fatal(err)
	}
	a, b := rowsOf(lite, table), rowsOf(pg, table)
	if len(a) != 1 || !equalLines(a, b) {
		t.Fatalf("the same row renders differently:\nsqlite:   %q\npostgres: %q", a, b)
	}
}

func TestDeliberateColumns_OtherColumnsStillCompared(t *testing.T) {
	src := fixtureDB(t, "mc_src_other", "secret_versions", 1)
	dst := fixtureDB(t, "mc_dst_other", "secret_versions", 1)
	if err := dst.Exec("UPDATE secret_versions SET encrypted_value = x'0304'").Error; err != nil {
		t.Fatal(err)
	}
	if equalLines(rowsOf(src, "secret_versions"), rowsOf(dst, "secret_versions")) {
		t.Fatal("a ciphertext difference must not be hidden by the cache_epoch exemption")
	}
}
