package sqliteintegrity

import (
	"database/sql"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// seedWithFreelist is seed plus a second table whose rows are deleted again,
// so the file has freelist pages (auto_vacuum is off by default).
func seedWithFreelist(t *testing.T, path string) {
	t.Helper()
	seed(t, path)
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer db.Close() //nolint:errcheck
	_, err = db.Exec("CREATE TABLE junk(v BLOB); INSERT INTO junk SELECT randomblob(3000) FROM t LIMIT 200; DELETE FROM junk")
	require.NoError(t, err)
	_, err = db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	require.NoError(t, err)
	var free int
	require.NoError(t, db.QueryRow("PRAGMA freelist_count").Scan(&free))
	require.Positive(t, free, "premise: the file has freelist pages")
}

// header reads the page size and the first freelist trunk page from the
// database header.
func header(t *testing.T, path string) (pageSize, trunk int64) {
	t.Helper()
	h := make([]byte, 100)
	f, err := os.Open(path)
	require.NoError(t, err)
	defer f.Close() //nolint:errcheck
	_, err = f.ReadAt(h, 0)
	require.NoError(t, err)
	pageSize = int64(binary.BigEndian.Uint16(h[16:18]))
	if pageSize == 1 {
		pageSize = 65536
	}
	return pageSize, int64(binary.BigEndian.Uint32(h[32:36]))
}

// tableOK runs the single-table form for one table.
func tableOK(t *testing.T, path, table string) bool {
	t.Helper()
	return check(t, path, table).OK
}

// TestTableByTable_WhatThePerTableFormCovers pins what integrity_check(<table>)
// sees and what it leaves out, so nothing claims more:
//   - the freelist is walked only by integrity_check("sqlite_schema"), never by
//     the check of an ordinary table; CheckTableByTable starts with
//     sqlite_schema, so a damaged freelist is found;
//   - a page that belongs to nothing (in no b-tree, not on the freelist) passes
//     the per-table form for EVERY table, sqlite_schema included, and fails
//     only the whole-database integrity_check of `admin validate`.
func TestTableByTable_WhatThePerTableFormCovers(t *testing.T) {
	t.Run("freelist: found through sqlite_schema only", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "a.db")
		seedWithFreelist(t, path)
		size, trunk := header(t, path)
		require.Positive(t, trunk, "premise: a freelist trunk page")
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		require.NoError(t, err)
		// Bytes 4..7 of a trunk page count its leaf pages; a huge count makes
		// the freelist walk read past the page.
		_, err = f.WriteAt([]byte{0x7f, 0xff, 0xff, 0xff}, (trunk-1)*size+4)
		require.NoError(t, err)
		require.NoError(t, f.Close())

		require.True(t, tableOK(t, path, "t"), "an ordinary table's check does not walk the freelist")
		require.True(t, tableOK(t, path, "junk"), "an ordinary table's check does not walk the freelist")
		schema := check(t, path, "sqlite_schema")
		require.False(t, schema.OK)
		require.Contains(t, strings.Join(schema.Problems, "\n"), "Freelist")
		require.False(t, check(t, path, "").OK)

		rep, err := CheckTableByTable(t.Context(), path, fast)
		require.NoError(t, err)
		require.Equal(t, Damaged, rep.Outcome)
		require.Equal(t, "sqlite_schema", rep.Table)
	})
	t.Run("page that belongs to nothing: left out", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "a.db")
		seed(t, path)
		size, _ := header(t, path)
		st, err := os.Stat(path)
		require.NoError(t, err)
		pages := st.Size() / size
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		require.NoError(t, err)
		// One more zero page at the end, and the header's page count raised
		// to include it: a page in no b-tree and not on the freelist.
		_, err = f.WriteAt(make([]byte, size), pages*size)
		require.NoError(t, err)
		n := make([]byte, 4)
		binary.BigEndian.PutUint32(n, uint32(pages+1)) //nolint:gosec // a small test file
		_, err = f.WriteAt(n, 28)
		require.NoError(t, err)
		require.NoError(t, f.Close())

		rep, err := CheckTableByTable(t.Context(), path, fast)
		require.NoError(t, err)
		require.Equal(t, Passed, rep.Outcome, "the per-table form does not account for every page")
		whole := check(t, path, "")
		require.False(t, whole.OK, "the whole-database form does")
		require.Contains(t, whole.Problems[0], "never used")
	})
}
