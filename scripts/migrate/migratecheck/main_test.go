//go:build ignore

// Run with: go test -tags ignore ./scripts/migrate/migratecheck
// (main.go is excluded from every default build by the same tag).

package main

import (
	"sort"
	"testing"

	"gorm.io/gorm"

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
