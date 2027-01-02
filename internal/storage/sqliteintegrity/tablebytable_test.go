package sqliteintegrity

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var fast = Options{Pause: time.Millisecond, WALPoll: time.Millisecond}

func TestCheckTableByTable_HealthyPasses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	seedWithFreelist(t, path)
	rep, err := CheckTableByTable(t.Context(), path, fast)
	require.NoError(t, err)
	require.Equal(t, Passed, rep.Outcome, "%+v", rep)
	require.Equal(t, 3, rep.Tables, "sqlite_schema, junk and t")
	require.NotEmpty(t, rep.PreRead)
	require.NotEmpty(t, rep.Slowest)
}

// An index that disagrees with its table is found, and the report names the
// table and carries SQLite's lines.
func TestCheckTableByTable_DamagedIndexIsFound(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	seed(t, path)
	damageIndex(t, path)
	rep, err := CheckTableByTable(t.Context(), path, fast)
	require.NoError(t, err)
	require.Equal(t, Damaged, rep.Outcome)
	require.Equal(t, "t", rep.Table)
	require.NotEmpty(t, rep.Result.Problems)
}

// A file that is not a database is Damaged, not an error.
func TestCheckTableByTable_NotADatabaseIsDamaged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	require.NoError(t, os.WriteFile(path, append([]byte("not an SQLite file at all, just bytes........."), make([]byte, 8192)...), 0o600))
	rep, err := CheckTableByTable(t.Context(), path, fast)
	require.NoError(t, err)
	require.Equal(t, Damaged, rep.Outcome)
}

// The check never writes the main file, healthy or damaged.
func TestCheckTableByTable_WritesNothing(t *testing.T) {
	for _, damaged := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "a.db")
		seed(t, path)
		if damaged {
			damageIndex(t, path)
		}
		before, err := os.ReadFile(path)
		require.NoError(t, err)
		_, err = CheckTableByTable(t.Context(), path, fast)
		require.NoError(t, err)
		after, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, sha256.Sum256(before), sha256.Sum256(after), "damaged=%t", damaged)
	}
}

// When the WAL grows past the limit while a table is read, the check gives
// up: it is not a pass, and it says which table and why. The check of t is
// held open until it is cancelled, and the WAL "grows" once it has started.
func TestCheckTableByTable_GivesUpWhenTheWALGrows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	seed(t, path)
	var grown atomic.Bool
	opt := fast
	opt.WALGrowthLimit = 1 << 20
	opt.walSize = func(string) int64 {
		if grown.Load() {
			return 2 << 20
		}
		return 0
	}
	opt.check = func(ctx context.Context, db *sql.DB, table string) (Result, error) {
		if table != "t" {
			return Check(ctx, db, table)
		}
		grown.Store(true)
		<-ctx.Done()
		return Result{}, ctx.Err()
	}
	rep, err := CheckTableByTable(t.Context(), path, opt)
	require.NoError(t, err)
	require.Equal(t, GaveUp, rep.Outcome, "%+v", rep)
	require.Equal(t, "t", rep.Table)
	require.Equal(t, 1, rep.Tables, "sqlite_schema was checked before t")
	require.Contains(t, rep.Reason, "WAL grew by more than 1.0 MB while table t was read")
}

// The WAL watcher interrupts a real SQLite statement that is still running:
// the read stops, and the error is errWALLimit.
func TestCheckWatchingWAL_InterruptsARunningRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	seed(t, path)
	db, err := OpenReadOnly(t.Context(), path)
	require.NoError(t, err)
	defer db.Close() //nolint:errcheck

	var grown atomic.Bool
	opt := Options{WALGrowthLimit: 1, WALPoll: time.Millisecond, walSize: func(string) int64 {
		if grown.Load() {
			return 10
		}
		return 0
	}}
	// A statement that runs until it is interrupted, standing in for a long table.
	opt.check = func(ctx context.Context, db *sql.DB, _ string) (Result, error) {
		var n int64
		return Result{}, db.QueryRowContext(ctx, "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT count(*) FROM c").Scan(&n)
	}
	time.AfterFunc(50*time.Millisecond, func() { grown.Store(true) })
	start := time.Now()
	_, err = checkWatchingWAL(t.Context(), db, path, "t", opt)
	require.ErrorIs(t, err, errWALLimit)
	require.Less(t, time.Since(start), 10*time.Second, "the read was interrupted, not left to run")
}

// Cancelling the context (server shutdown) stops the check with ctx's error.
func TestCheckTableByTable_StopsOnCancel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	seedWithFreelist(t, path)
	ctx, cancel := context.WithCancel(t.Context())
	opt := Options{Pause: time.Hour}
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	_, err := CheckTableByTable(ctx, path, opt)
	require.ErrorIs(t, err, context.Canceled)
	require.Less(t, time.Since(start), 10*time.Second)
}

// A second check while one is running is refused, not run alongside.
func TestCheckTableByTable_NeverTwoAtOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	seed(t, path)
	started, release := make(chan struct{}), make(chan struct{})
	opt := fast
	opt.check = func(ctx context.Context, db *sql.DB, table string) (Result, error) {
		if table == "t" {
			close(started)
			<-release
		}
		return Check(ctx, db, table)
	}
	first := make(chan error, 1)
	go func() {
		_, err := CheckTableByTable(t.Context(), path, opt)
		first <- err
	}()
	<-started
	_, err := CheckTableByTable(t.Context(), path, fast)
	require.ErrorIs(t, err, ErrAlreadyRunning)
	close(release)
	require.NoError(t, <-first)
	rep, err := CheckTableByTable(t.Context(), path, fast)
	require.NoError(t, err, "the guard is released when a check ends")
	require.Equal(t, Passed, rep.Outcome)
}

// seedKinds writes a file with every page kind in use: a one-page table
// (small), a table with interior pages and an index (t from seed, grown), and
// a row longer than a page (big, overflow pages).
func seedKinds(t *testing.T, path string) {
	t.Helper()
	seed(t, path)
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer db.Close() //nolint:errcheck
	for _, q := range []string{
		"CREATE TABLE small(v TEXT)", "INSERT INTO small VALUES ('one row')",
		"CREATE TABLE big(v BLOB)", "INSERT INTO big VALUES (randomblob(20000))",
		"INSERT INTO t(v) SELECT v || '-more' FROM t",
		"PRAGMA wal_checkpoint(TRUNCATE)",
	} {
		_, err = db.Exec(q)
		require.NoError(t, err, q)
	}
}

// flipInPage flips bit of byte off in the first page of the given dbstat
// pagetype that belongs to name (off < 0 counts from the page's end).
func flipInPage(t *testing.T, path, name, pagetype string, off int64, bit byte) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	var size, page int64
	require.NoError(t, db.QueryRow("PRAGMA page_size").Scan(&size))
	require.NoError(t, db.QueryRow("SELECT pageno FROM dbstat WHERE name = ? AND pagetype = ? ORDER BY pageno LIMIT 1", name, pagetype).Scan(&page),
		"premise: %s has a %s page", name, pagetype)
	require.NoError(t, db.Close())
	if off < 0 {
		off += size
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	require.NoError(t, err)
	defer f.Close() //nolint:errcheck
	b := make([]byte, 1)
	_, err = f.ReadAt(b, (page-1)*size+off)
	require.NoError(t, err)
	b[0] ^= bit
	_, err = f.WriteAt(b, (page-1)*size+off)
	require.NoError(t, err)
}

// One flipped bit in a page in use, one case per page kind plus one in an
// index, is found by the check the server runs and names the table.
func TestCheckTableByTable_FindsOneFlippedBitPerPageKind(t *testing.T) {
	for _, c := range []struct {
		name, object, pagetype string
		off                    int64
		bit                    byte
		table                  string
	}{
		// The top bit of the first cell pointer (after the 8- or 12-byte
		// header) points past the end of the page.
		{"table leaf page", "small", "leaf", 8, 0x80, "small"},
		{"table interior page", "t", "internal", 12, 0x80, "t"},
		// The first 4 bytes of an overflow page link to the next one.
		{"overflow page", "big", "overflow", 0, 0x40, "big"},
		// The last byte of an index leaf page is the rowid of its last entry:
		// the index then disagrees with its table.
		{"index leaf page", "t_v", "leaf", -1, 0x01, "t"},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "a.db")
			seedKinds(t, path)
			healthy, err := CheckTableByTable(t.Context(), path, fast)
			require.NoError(t, err)
			require.Equal(t, Passed, healthy.Outcome, "premise: the seeded file is healthy")
			flipInPage(t, path, c.object, c.pagetype, c.off, c.bit)
			rep, err := CheckTableByTable(t.Context(), path, fast)
			require.NoError(t, err)
			require.Equal(t, Damaged, rep.Outcome, "%+v", rep)
			require.Equal(t, c.table, rep.Table)
			require.NotEmpty(t, rep.Result.Problems)
		})
	}
}
