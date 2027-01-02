// validate_integrity_damage_test.go -- DB-INTEGRITY-1 item 1: `admin validate`
// ran no structural check on the SQLite file, so a database with damaged pages
// passed. It now runs PRAGMA integrity_check and fails on anything but "ok".
//
// Each case damages a real, migrated keyorix database by flipping ONE bit in a
// page that is in use, found with SQLite's dbstat table, in a table the rest
// of validate never reads (so only the new check can notice it). The bits are
// chosen in the page's structure (a cell pointer, an overflow chain link, an
// index key); integrity_check does not promise to notice a flipped bit inside a
// stored value, and no test here claims it does.
//
// This file only uses symbols that exist on main, so redproof.sh shows a
// behavioural red (validate returns nil on the damaged file).
//
// Not t.Parallel(): package convention (chdirTest, configPathFlag, os.Stdout).
package admin

import (
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

// seedIntegrityDatabase creates the real schema, then fills tables validate
// never reads: login_attempts (one leaf page), tags (enough rows for an
// interior page, and its unique index) and settings (one value longer than a
// page, so it has overflow pages). The WAL is folded into the main file and
// the handle closed, so the bytes flipped afterwards are the ones SQLite reads.
func seedIntegrityDatabase(t *testing.T) *config.Config {
	t.Helper()
	cfg := writeTransportDiagnoseConfig(t, loopbackHTTP, "")
	st, err := createStorageClosedAtCleanup(t, cfg)
	require.NoError(t, err)
	closeStorage(st)

	db, err := sql.Open("sqlite", cfg.Storage.Database.Path)
	require.NoError(t, err)
	defer db.Close() //nolint:errcheck
	tx, err := db.Begin()
	require.NoError(t, err)
	_, err = tx.Exec("INSERT INTO login_attempts(ip, attempted_at) VALUES ('192.0.2.1', '2027-01-01 00:00:00')")
	require.NoError(t, err)
	for i := range 3000 {
		_, err = tx.Exec("INSERT INTO tags(name) VALUES (?)", fmt.Sprintf("tag-%05d-%s", i, strings.Repeat("t", 40)))
		require.NoError(t, err)
	}
	_, err = tx.Exec("INSERT INTO settings(user_id, key, value) VALUES (1, 'large', ?)", strings.Repeat("v", 20000))
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
	_, err = db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	require.NoError(t, err)
	return cfg
}

// pageOf returns the page size and the number of one page of the given dbstat
// pagetype ("leaf", "internal", "overflow") that belongs to name.
func pageOf(t *testing.T, path, name, pagetype string) (pageSize int64, pageNo int64) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer db.Close() //nolint:errcheck
	require.NoError(t, db.QueryRow("PRAGMA page_size").Scan(&pageSize))
	err = db.QueryRow("SELECT pageno FROM dbstat WHERE name = ? AND pagetype = ? ORDER BY pageno LIMIT 1", name, pagetype).Scan(&pageNo)
	require.NoError(t, err, "premise: %s has a %s page", name, pagetype)
	require.Greater(t, pageNo, int64(1), "premise: not the schema page")
	return pageSize, pageNo
}

// indexOf is the name of an index on table (the unique index of tags.name).
func indexOf(t *testing.T, path, table string) string {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer db.Close() //nolint:errcheck
	var name string
	require.NoError(t, db.QueryRow("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = ? ORDER BY name LIMIT 1", table).Scan(&name))
	return name
}

// flipBit flips one bit of byte off inside page pageNo (1-based) of path.
func flipBit(t *testing.T, path string, pageSize, pageNo, off int64, bit byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	require.NoError(t, err)
	defer f.Close() //nolint:errcheck
	at := (pageNo-1)*pageSize + off
	b := make([]byte, 1)
	_, err = f.ReadAt(b, at)
	require.NoError(t, err)
	b[0] ^= bit
	_, err = f.WriteAt(b, at)
	require.NoError(t, err)
}

type damageCase struct {
	name string
	// damage flips one bit in the seeded database at path.
	damage func(t *testing.T, path string)
}

// firstCellPointerHighBit flips the top bit of a b-tree page's first cell
// pointer, which then points past the end of the page. The pointer array
// starts after the 8-byte (leaf) or 12-byte (interior) page header.
func firstCellPointerHighBit(table, pagetype string, header int64) func(t *testing.T, path string) {
	return func(t *testing.T, path string) {
		size, no := pageOf(t, path, table, pagetype)
		flipBit(t, path, size, no, header, 0x80)
	}
}

func integrityDamageCases() []damageCase {
	return []damageCase{
		{"table leaf page", firstCellPointerHighBit("login_attempts", "leaf", 8)},
		{"table interior page", firstCellPointerHighBit("tags", "internal", 12)},
		{"overflow page", func(t *testing.T, path string) {
			// The first 4 bytes of an overflow page link to the next one; a high
			// bit there names a page far past the end of the file.
			size, no := pageOf(t, path, "settings", "overflow")
			flipBit(t, path, size, no, 0, 0x40)
		}},
		{"index leaf page", func(t *testing.T, path string) {
			// The last byte of an index leaf page is the last byte of a cell:
			// the rowid the index entry points at. Flipping its low bit makes
			// the index disagree with its table, which integrity_check reports
			// and quick_check does not look for.
			idx := indexOf(t, path, "tags")
			size, no := pageOf(t, path, idx, "leaf")
			flipBit(t, path, size, no, size-1, 0x01)
		}},
	}
}

// TestValidate_FailsOnDamagedSQLiteFile: one flipped bit in a page in use makes
// validate fail with a non-zero exit, show SQLite's lines and the advice, and
// never print the all-passed summary.
func TestValidate_FailsOnDamagedSQLiteFile(t *testing.T) {
	for _, c := range integrityDamageCases() {
		t.Run(c.name, func(t *testing.T) {
			cfg := seedIntegrityDatabase(t)
			c.damage(t, cfg.Storage.Database.Path)

			out, err := runValidateForTest(t)
			require.Error(t, err, "validate must fail on a damaged file; output:\n%s", out)
			require.Contains(t, out, "Database integrity (SQLite PRAGMA integrity_check): FAILED")
			require.Contains(t, out, "Restore from a backup")
			require.NotContains(t, out, "All validations passed")
		})
	}
}

// TestValidate_HealthySeededDatabasePasses is the other direction: the same
// seeded database, undamaged, raises no alarm.
func TestValidate_HealthySeededDatabasePasses(t *testing.T) {
	seedIntegrityDatabase(t)
	out, err := runValidateForTest(t)
	require.NoError(t, err, "output:\n%s", out)
	require.Contains(t, out, "Database integrity (SQLite PRAGMA integrity_check): OK")
}
