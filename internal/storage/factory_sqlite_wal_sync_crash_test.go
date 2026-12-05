package storage

// factory_sqlite_wal_sync_crash_test.go — what a power cut keeps of the
// synchronous=NORMAL read-audit commits of SQLite audit_durability standard
// (ADR-112 Amendments 7 and 8). This file uses nothing the -wal sync task
// added, so it builds on the commit before it: its test shows the unbounded
// tail as it was there, and its helpers serve the task's own tests.
//
// A power cut is simulated, not performed: no test on a development host can
// cut power under the database (Amendment 7, "Proof status"). The model is the
// one fsync gives: every byte of the -wal file written before an fsync of it
// returned is on disk, nothing after it is guaranteed. The crash image is the
// database file plus the -wal file cut at the last such point; SQLite then
// recovers it exactly as after a real crash (frame checksums and salt, replay
// up to the last valid commit frame). The main database file is not touched
// in the window (no checkpoint), so its bytes are already durable.

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// sqliteWALHeaderSize and sqliteWALFrameHeaderSize are the -wal file's fixed
// sizes (https://sqlite.org/fileformat2.html#walformat).
const (
	sqliteWALHeaderSize      = 32
	sqliteWALFrameHeaderSize = 24
)

// walCrashTestStorage opens a file-backed SQLite store through the production
// factory at audit_durability level, with extra applied to the config first,
// and returns it with its database path. Closed at cleanup.
func walCrashTestStorage(t *testing.T, level string, extra func(*config.Config)) (*store.LocalStorage, string) {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	t.Cleanup(i18n.ResetForTesting)
	cfg := &config.Config{}
	cfg.Storage.Type = "sqlite"
	cfg.Storage.Database.Path = filepath.Join(t.TempDir(), "wal-sync.db")
	cfg.Storage.Database.AuditDurability = level
	if extra != nil {
		extra(cfg)
	}
	st, err := NewStorageFactory().CreateStorage(cfg)
	require.NoError(t, err)
	ls, ok := st.(*store.LocalStorage)
	require.True(t, ok, "CreateStorage returned %T", st)
	t.Cleanup(func() { _ = ls.Close() })
	return ls, cfg.Storage.Database.Path
}

// resetWAL checkpoints everything into the database file and truncates the
// -wal file to zero, so the window under test starts with an empty log and an
// already-durable database file.
func resetWAL(t *testing.T, ls *store.LocalStorage, dbPath string) {
	t.Helper()
	var res struct{ Busy, Log, Checkpointed int }
	require.NoError(t, ls.DB().Raw("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&res).Error)
	require.Zero(t, res.Busy, "the TRUNCATE checkpoint must complete")
	require.Zero(t, walSize(t, dbPath))
}

func walSize(t *testing.T, dbPath string) int64 {
	t.Helper()
	fi, err := os.Stat(dbPath + "-wal")
	require.NoError(t, err)
	return fi.Size()
}

// crashImage writes the state a power cut leaves when only the first
// walDurable bytes of the -wal file reached the disk, and returns its path.
func crashImage(t *testing.T, dbPath string, walDurable int64) string {
	t.Helper()
	dir := t.TempDir()
	img := filepath.Join(dir, "crash.db")
	copyFilePrefix(t, dbPath, img, -1)
	copyFilePrefix(t, dbPath+"-wal", img+"-wal", walDurable)
	return img
}

func copyFilePrefix(t *testing.T, src, dst string, n int64) {
	t.Helper()
	in, err := os.Open(src) // #nosec G304 -- test temp file
	require.NoError(t, err)
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- test temp file
	require.NoError(t, err)
	var r io.Reader = in
	if n >= 0 {
		r = io.LimitReader(in, n)
	}
	_, err = io.Copy(out, r)
	require.NoError(t, err)
	require.NoError(t, out.Close())
}

// recoverCrashImage opens the image (SQLite runs WAL recovery), verifies the
// audit chain and returns the surviving audit rows' descriptions in id order.
func recoverCrashImage(t *testing.T, img string) []string {
	t.Helper()
	db, err := openSQLiteGorm(sqliteDSN(img))
	require.NoError(t, err)
	rec := store.NewLocalStorage(db)
	defer func() { _ = rec.Close() }()
	res, err := rec.VerifyAuditChain(context.Background(), nil)
	require.NoError(t, err)
	require.True(t, res.Valid, "the recovered audit chain must verify (a prefix, never a gap or a fork): %+v", res)
	var rows []models.AuditEvent
	require.NoError(t, db.Order("id ASC").Find(&rows).Error)
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.Description)
	}
	return out
}

// requireEveryFrameCutIsAPrefix cuts the -wal file at every frame boundary
// from..to and checks each recovered chain: valid, and a prefix of want (the
// rows in commit order). It is the chain-integrity check after recovery for
// every point a power cut could stop the disk at, not only the last sync.
func requireEveryFrameCutIsAPrefix(t *testing.T, ls *store.LocalStorage, dbPath string, from, to int64, want []string) {
	t.Helper()
	var pageSize int64
	require.NoError(t, ls.DB().Raw("PRAGMA page_size").Scan(&pageSize).Error)
	frame := sqliteWALFrameHeaderSize + pageSize
	prev := -1
	for cut := from; cut <= to; cut += frame {
		got := recoverCrashImage(t, crashImage(t, dbPath, cut))
		require.LessOrEqual(t, len(got), len(want))
		require.Equal(t, want[:len(got)], got, "cut at %d: the survivors must be a prefix of the commit order", cut)
		require.GreaterOrEqual(t, len(got), prev, "a longer -wal prefix never recovers fewer rows")
		prev = len(got)
	}
	require.Zero(t, (to-sqliteWALHeaderSize)%frame, "the -wal file ends on a frame boundary")
}

// writeTailSequence is the workload of the crash tests: one mutation audit row
// (FULL: its commit fsyncs the -wal file) and then reads read audits, each in
// its own batch (NORMAL when the store has a read-audit connection). It
// returns the -wal size right after the FULL commit, the durable point every
// level shares, and the rows in commit order.
func writeTailSequence(t *testing.T, ls *store.LocalStorage, dbPath string, reads int) (fullDurable int64, want []string) {
	t.Helper()
	ctx := context.Background()
	resetWAL(t, ls, dbPath)
	full := readAuditEvent("secret.updated", true, 0)
	require.NoError(t, ls.LogAuditEvent(ctx, full))
	fullDurable = walSize(t, dbPath)
	want = append(want, full.Description)
	for i := 1; i <= reads; i++ {
		ev := readAuditEvent("secret.read", true, i)
		require.NoError(t, ls.LogAuditEvent(ctx, ev))
		want = append(want, ev.Description)
	}
	require.Greater(t, walSize(t, dbPath), fullDurable, "the read audits must have appended frames")
	return fullDurable, want
}

// TestSQLiteNormalReadAudits_WithoutSyncTask_TailIsLostToAPowerCut is the
// unbounded tail of Amendment 7 as it stood before Amendment 8: read audits
// committed on the NORMAL connection, then an idle database. Nothing fsyncs
// the -wal file after the last FULL commit, however long the database stays
// idle, so a power cut keeps only the FULL row. The store is built the way the
// factory built it before the task existed: a read-audit connection and no
// task. The recovered chain is still valid (a tail, never a gap).
func TestSQLiteNormalReadAudits_WithoutSyncTask_TailIsLostToAPowerCut(t *testing.T) {
	ls, dbPath := walCrashTestStorage(t, "strict", nil)
	cfg := &config.Config{}
	cfg.Storage.Type = "sqlite"
	cfg.Storage.Database.AuditDurability = "standard"
	readDB, err := openSQLiteReadAuditDB(cfg, dbPath, ls.DB())
	require.NoError(t, err)
	require.NotNil(t, readDB)
	ls.SetSQLiteReadAuditDB(readDB)

	seen := recordAuditBatchCommits(t)
	fullDurable, want := writeTailSequence(t, ls, dbPath, 3)
	got := seen()
	require.Len(t, got, 4)
	for _, c := range got[1:] {
		require.True(t, c.normal, "the read audits must commit on the NORMAL connection")
	}

	time.Sleep(300 * time.Millisecond) // idle; nothing will sync

	survivors := recoverCrashImage(t, crashImage(t, dbPath, fullDurable))
	require.Equal(t, want[:1], survivors,
		"without a sync task a power cut after an idle period loses every NORMAL read audit since the last FULL commit")
	requireEveryFrameCutIsAPrefix(t, ls, dbPath, fullDurable, walSize(t, dbPath), want)
}
