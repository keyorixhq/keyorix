package sqliteintegrity

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// seed writes a WAL-mode database with a rowid table and an index on it, folds
// the WAL into the file and closes it.
func seed(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)")
	require.NoError(t, err)
	defer db.Close() //nolint:errcheck
	_, err = db.Exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); CREATE INDEX t_v ON t(v)")
	require.NoError(t, err)
	tx, err := db.Begin()
	require.NoError(t, err)
	for i := range 2000 {
		_, err = tx.Exec("INSERT INTO t(v) VALUES (?)", fmt.Sprintf("v-%05d-%s", i, strings.Repeat("x", 30)))
		require.NoError(t, err)
	}
	require.NoError(t, tx.Commit())
	_, err = db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	require.NoError(t, err)
}

// damageIndex flips the low bit of the last byte of the first leaf page of
// t_v: the rowid of an index entry, so the index no longer matches the table.
func damageIndex(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	var size, page int64
	require.NoError(t, db.QueryRow("PRAGMA page_size").Scan(&size))
	require.NoError(t, db.QueryRow("SELECT pageno FROM dbstat WHERE name='t_v' AND pagetype='leaf' ORDER BY pageno LIMIT 1").Scan(&page))
	require.NoError(t, db.Close())
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	require.NoError(t, err)
	defer f.Close() //nolint:errcheck
	b := make([]byte, 1)
	at := page*size - 1
	_, err = f.ReadAt(b, at)
	require.NoError(t, err)
	b[0] ^= 1
	_, err = f.WriteAt(b, at)
	require.NoError(t, err)
}

func check(t *testing.T, path, table string) Result {
	t.Helper()
	db, err := OpenReadOnly(t.Context(), path)
	require.NoError(t, err)
	defer db.Close() //nolint:errcheck
	r, err := Check(t.Context(), db, table)
	require.NoError(t, err)
	return r
}

func TestCheck_HealthyIsOK(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	seed(t, path)
	require.True(t, check(t, path, "").OK)
	require.True(t, check(t, path, "t").OK)
}

// The index damage is found by integrity_check, whole-database and
// single-table, but not by quick_check, which does not compare an index with
// its table. This is why admin validate runs integrity_check.
func TestCheck_IndexDisagreeingWithTableFails_QuickCheckMissesIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	seed(t, path)
	damageIndex(t, path)

	whole := check(t, path, "")
	require.False(t, whole.OK)
	require.NotEmpty(t, whole.Problems)
	require.LessOrEqual(t, len(whole.Problems), MaxReportedProblems)
	require.False(t, check(t, path, "t").OK, "the single-table form covers the table's indexes")

	db, err := OpenReadOnly(t.Context(), path)
	require.NoError(t, err)
	defer db.Close() //nolint:errcheck
	var quick string
	require.NoError(t, db.QueryRow("PRAGMA quick_check").Scan(&quick))
	require.Equal(t, "ok", quick, "premise: quick_check does not see an index/table mismatch")
}

// Opening and checking never changes the main file, and a missing file is
// not created (mode=ro).
func TestOpenReadOnly_WritesNothingAndCreatesNothing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.db")
	seed(t, path)
	damageIndex(t, path)
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	_ = check(t, path, "")
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, sha256.Sum256(before), sha256.Sum256(after))

	db, err := OpenReadOnly(t.Context(), filepath.Join(dir, "missing.db"))
	if err == nil {
		_ = db.Close()
	}
	require.Error(t, err)
	_, err = os.Stat(filepath.Join(dir, "missing.db"))
	require.True(t, os.IsNotExist(err))
}

// A path with characters SQLite's URI parser treats specially opens that
// exact file, read-only, and never a shorter name beside it.
func TestOpenReadOnly_PathIsEscaped(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.db")
	seed(t, plain)
	path := filepath.Join(dir, "a?mode=rwc#b%41.db")
	require.NoError(t, os.Rename(plain, path))
	require.True(t, check(t, path, "").OK)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, e := range entries {
		require.True(t, strings.HasPrefix(e.Name(), "a?mode=rwc#b%41.db"), "unexpected file %s", e.Name())
	}
}

func TestWholeDatabaseQuery_MatchesMaxReportedProblems(t *testing.T) {
	require.Equal(t, fmt.Sprintf("PRAGMA integrity_check(%d)", MaxReportedProblems+1), wholeDatabaseQuery)
}

// A NUL cannot be part of the name; any other name is a bound parameter, never
// SQL: a table whose name contains a quote is listed and checked like the rest,
// and a name that looks like SQL is only a name.
func TestCheck_OddTableNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	seed(t, path)
	w, err := sql.Open("sqlite", "file:"+path)
	require.NoError(t, err)
	_, err = w.Exec(`CREATE TABLE "we""ird"(a); INSERT INTO "we""ird" VALUES (1)`)
	require.NoError(t, err)
	require.NoError(t, w.Close())

	db, err := OpenReadOnly(t.Context(), path)
	require.NoError(t, err)
	defer db.Close() //nolint:errcheck
	_, err = Check(t.Context(), db, "t\x00x")
	require.Error(t, err)
	_, err = Check(t.Context(), db, `t") ; DROP TABLE t; --`)
	require.ErrorContains(t, err, "no such table")
	tables, err := Tables(t.Context(), db)
	require.NoError(t, err)
	require.Contains(t, tables, `we"ird`)
	require.Contains(t, tables, "t", "nothing was dropped")
	for _, name := range tables {
		r, err := Check(t.Context(), db, name)
		require.NoError(t, err, name)
		require.True(t, r.OK, name)
	}
}

// IsCorruptError goes by SQLite's result code: a path whose text says
// "malformed" or "not a database" does not turn a missing-file error into
// damage, and a real non-database file is still damage.
func TestIsCorruptError_UsesTheResultCodeNotThePathText(t *testing.T) {
	dir := t.TempDir()
	_, err := OpenReadOnly(t.Context(), filepath.Join(dir, "malformed not a database SQLITE_CORRUPT", "a.db"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "malformed", "premise: the path is in the error text")
	require.False(t, IsCorruptError(err))

	garbage := filepath.Join(dir, "garbage.db")
	require.NoError(t, os.WriteFile(garbage, []byte(strings.Repeat("not sqlite at all ", 400)), 0o600))
	_, err = OpenReadOnly(t.Context(), garbage)
	require.Error(t, err)
	require.True(t, IsCorruptError(err), "%v", err)
}

func TestPreRead_ReadsFileAndWAL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.db")
	require.NoError(t, os.WriteFile(path, make([]byte, 3<<20+5), 0o600))
	n, err := PreRead(t.Context(), path)
	require.NoError(t, err)
	require.Equal(t, int64(3<<20+5), n)
	require.NoError(t, os.WriteFile(path+"-wal", make([]byte, 7), 0o600))
	n, err = PreRead(t.Context(), path)
	require.NoError(t, err)
	require.Equal(t, int64(3<<20+12), n)
	total, err := DatabaseBytes(path)
	require.NoError(t, err)
	require.Equal(t, n, total)
}

func TestPreRead_StopsOnCancel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	require.NoError(t, os.WriteFile(path, make([]byte, 4<<20), 0o600))
	ctx, cancel := contextCancelled(t)
	defer cancel()
	_, err := PreRead(ctx, path)
	require.ErrorIs(t, err, ctx.Err())
}

func TestFormatBytes(t *testing.T) {
	require.Equal(t, "512 B", FormatBytes(512))
	require.Equal(t, "2.0 KB", FormatBytes(2048))
	require.Equal(t, "114.0 MB", FormatBytes(114<<20))
	require.Equal(t, "1.5 GB", FormatBytes(3<<29))
}

func contextCancelled(t *testing.T) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	return ctx, cancel
}
