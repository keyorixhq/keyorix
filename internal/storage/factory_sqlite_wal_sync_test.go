package storage

// factory_sqlite_wal_sync_test.go — the -wal sync task of SQLite
// audit_durability standard (ADR-112 Amendment 8, Decision 1): it bounds the
// tail a power cut can lose, does nothing on an idle database, runs a final
// sync at Close, and fails closed to strict on repeated failure without
// dropping or reordering a row.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/storage/auditsync"
)

// walSyncRecord is one call of the task's fsync, with the -wal size just
// before it: every byte below that size is durable once the call succeeded.
type walSyncRecord struct {
	size int64
	err  error
}

// recordWALSyncs wraps the fsync every task created after this call uses,
// recording each call; fail, when set, decides whether a call fails instead.
func recordWALSyncs(t *testing.T, fail func(n int) error) func() []walSyncRecord {
	t.Helper()
	var mu sync.Mutex
	var recs []walSyncRecord
	prev := sqliteWALSyncFile
	sqliteWALSyncFile = func(path string) error {
		mu.Lock()
		n := len(recs)
		mu.Unlock()
		var size int64 = -1
		if fi, err := os.Stat(path); err == nil {
			size = fi.Size()
		}
		var err error
		if fail != nil {
			err = fail(n)
		}
		if err == nil {
			err = fsyncFile(path)
		}
		mu.Lock()
		recs = append(recs, walSyncRecord{size: size, err: err})
		mu.Unlock()
		return err
	}
	t.Cleanup(func() { sqliteWALSyncFile = prev })
	return func() []walSyncRecord {
		mu.Lock()
		defer mu.Unlock()
		return append([]walSyncRecord(nil), recs...)
	}
}

func withSyncInterval(v string) func(*config.Config) {
	return func(c *config.Config) { c.Storage.Database.AuditSyncInterval = v }
}

// durableWALBytes is the largest -wal prefix known durable: the FULL commit's
// and every successful task fsync's.
func durableWALBytes(fullDurable int64, recs []walSyncRecord) int64 {
	d := fullDurable
	for _, r := range recs {
		if r.err == nil && r.size > d {
			d = r.size
		}
	}
	return d
}

// TestSQLiteWALSync_PowerCutAfterIdleKeepsTheReadAudits is the red test of
// Decision 1: the workload of
// TestSQLiteNormalReadAudits_WithoutSyncTask_TailIsLostToAPowerCut, on a store
// the factory built at standard with audit_sync_interval 50ms. Within the
// interval the task fsyncs the -wal file, so a power cut after the idle period
// keeps every read audit, and the chain recovered at every frame cut verifies.
// Before the task existed this was the unbounded tail.
func TestSQLiteWALSync_PowerCutAfterIdleKeepsTheReadAudits(t *testing.T) {
	recs := recordWALSyncs(t, nil)
	ls, dbPath := walCrashTestStorage(t, "standard", withSyncInterval("50ms"))
	seen := recordAuditBatchCommits(t)

	start := time.Now()
	fullDurable, want := writeTailSequence(t, ls, dbPath, 3)
	got := seen()
	require.Len(t, got, 4)
	for _, c := range got[1:] {
		require.True(t, c.normal, "the read audits must commit on the NORMAL connection")
	}
	end := walSize(t, dbPath)

	require.Eventually(t, func() bool {
		_, pending := ls.SQLiteWALSyncTracker().Pending()
		return !pending
	}, 5*time.Second, 5*time.Millisecond, "the task must sync the pending read audits")
	t.Logf("pending cleared %s after the first write (interval 50ms)", time.Since(start))

	durable := durableWALBytes(fullDurable, recs())
	require.GreaterOrEqual(t, durable, end, "the task's fsync must cover every frame the read audits wrote")
	require.Equal(t, want, recoverCrashImage(t, crashImage(t, dbPath, durable)),
		"a power cut after the sync keeps every read audit")
	requireEveryFrameCutIsAPrefix(t, ls, dbPath, fullDurable, end, want)
}

// TestSQLiteWALSync_IdleDatabaseDoesNoSyncWork: with nothing committed on the
// NORMAL connection the task never fsyncs, however many intervals pass; one
// read audit costs one fsync, after which it is idle again.
func TestSQLiteWALSync_IdleDatabaseDoesNoSyncWork(t *testing.T) {
	recs := recordWALSyncs(t, nil)
	ls, _ := walCrashTestStorage(t, "standard", withSyncInterval("10ms"))

	time.Sleep(200 * time.Millisecond) // 20 intervals
	require.Empty(t, recs(), "an idle database must do no sync work")
	st := auditsync.Current()
	require.NotNil(t, st)
	require.Equal(t, auditsync.Status{IntervalMS: 10}, *st)

	require.NoError(t, ls.LogAuditEvent(context.Background(), readAuditEvent("secret.read", true, 1)))
	require.Eventually(t, func() bool { return len(recs()) == 1 }, 5*time.Second, 2*time.Millisecond)
	time.Sleep(200 * time.Millisecond)
	require.Len(t, recs(), 1, "after its one sync the task is idle again")
	st = auditsync.Current()
	require.EqualValues(t, 1, st.SyncsTotal)
	require.False(t, st.Pending)
	require.NotNil(t, st.LastSyncAt)
}

// TestSQLiteWALSync_FullCommitClearsThePendingState: a mutation's audit row
// commits on the FULL pool after a NORMAL read audit; its fsync covers the
// read audit's frames, so nothing is left pending and the task, whose interval
// is long enough not to tick in this test, has nothing to do.
func TestSQLiteWALSync_FullCommitClearsThePendingState(t *testing.T) {
	recs := recordWALSyncs(t, nil)
	ls, _ := walCrashTestStorage(t, "standard", withSyncInterval("5s"))
	ctx := context.Background()
	tr := ls.SQLiteWALSyncTracker()

	require.NoError(t, ls.LogAuditEvent(ctx, readAuditEvent("secret.read", true, 1)))
	_, pending := tr.Pending()
	require.True(t, pending)
	require.NoError(t, ls.LogAuditEvent(ctx, readAuditEvent("secret.updated", true, 2)))
	_, pending = tr.Pending()
	require.False(t, pending, "a FULL audit commit after the NORMAL one clears the pending state")
	require.Empty(t, recs())
	requireChainValid(t, ls, 2)
}

// TestSQLiteWALSync_CloseRunsAFinalSync: Close stops the task with one last
// sync of whatever is pending, before it closes the connections.
func TestSQLiteWALSync_CloseRunsAFinalSync(t *testing.T) {
	recs := recordWALSyncs(t, nil)
	ls, _ := walCrashTestStorage(t, "standard", withSyncInterval("5s"))
	require.NoError(t, ls.LogAuditEvent(context.Background(), readAuditEvent("secret.read", true, 1)))
	require.Empty(t, recs())
	require.NoError(t, ls.Close())
	got := recs()
	require.Len(t, got, 1, "Close must run one final sync")
	require.NoError(t, got[0].err)
	_, pending := ls.SQLiteWALSyncTracker().Pending()
	require.False(t, pending)
	require.Nil(t, auditsync.Current(), "a closed store's task no longer reports a status")
}

// TestSQLiteWALSync_RepeatedFailureFailsClosedToStrict: a failing fsync is
// logged, counted and retried, and leaves the commits pending; the third in a
// row moves every later audit batch to the FULL pool (strict) until restart.
// No row is dropped or reordered: the chain
// verifies with every row.
func TestSQLiteWALSync_RepeatedFailureFailsClosedToStrict(t *testing.T) {
	failing := true
	var mu sync.Mutex
	recs := recordWALSyncs(t, func(int) error {
		mu.Lock()
		defer mu.Unlock()
		if failing {
			return errors.New("injected fsync failure")
		}
		return nil
	})
	ls, _ := walCrashTestStorage(t, "standard", withSyncInterval("5s"))
	ctx := context.Background()
	tr := ls.SQLiteWALSyncTracker()
	walPath, err := sqliteWALPath(ls.DB())
	require.NoError(t, err)
	// A second task on the same tracker, driven by hand; the factory's own
	// task does not tick within this test.
	s := newSQLiteWALSyncer(walPath, time.Second, tr)
	seen := recordAuditBatchCommits(t)

	require.NoError(t, ls.LogAuditEvent(ctx, readAuditEvent("secret.read", true, 1)))
	for i := 1; i <= sqliteWALSyncFailClosedAfter; i++ {
		require.Error(t, s.syncIfPending())
		_, pending := tr.Pending()
		require.True(t, pending, "a failed sync leaves the commits pending")
		require.Equal(t, i == sqliteWALSyncFailClosedAfter, tr.FailedClosedUntilRestart(), "after %d failures", i)
	}
	st := s.status()
	require.EqualValues(t, sqliteWALSyncFailClosedAfter, st.FailuresTotal)
	require.EqualValues(t, sqliteWALSyncFailClosedAfter, st.ConsecutiveFailures)
	require.True(t, st.FailedClosedToStrict)
	require.True(t, st.Pending)
	require.NotNil(t, st.LastFailureAt)

	require.NoError(t, ls.LogAuditEvent(ctx, readAuditEvent("secret.read", true, 2)))
	got := seen()
	require.Len(t, got, 2)
	require.True(t, got[0].normal)
	require.False(t, got[1].normal, "after failing closed a read audit commits on the FULL pool")
	require.Equal(t, sqliteSynchronousFull, got[1].synchronous)

	_, pending := tr.Pending()
	require.False(t, pending, "the FULL commit's fsync covered the NORMAL row the failed syncs could not")

	mu.Lock()
	failing = false
	mu.Unlock()
	require.NoError(t, s.syncIfPending())
	require.Len(t, recs(), sqliteWALSyncFailClosedAfter, "nothing was pending, so no further fsync")
	require.True(t, tr.FailedClosedUntilRestart(), "failing closed lasts until restart")
	require.NoError(t, ls.LogAuditEvent(ctx, readAuditEvent("secret.read", true, 3)))
	require.False(t, seen()[2].normal)

	requireChainValid(t, ls, 3)
}

// TestSQLiteWALSync_NoTaskWhereNoNormalConnection: strict (the SQLite
// default) opens no NORMAL connection and starts no task.
func TestSQLiteWALSync_NoTaskWhereNoNormalConnection(t *testing.T) {
	recs := recordWALSyncs(t, nil)
	for _, level := range []string{"", "strict"} {
		ls, _ := walCrashTestStorage(t, level, nil)
		require.Nil(t, ls.SQLiteWALSyncTracker())
		require.Nil(t, auditsync.Current())
		require.NoError(t, ls.LogAuditEvent(context.Background(), readAuditEvent("secret.read", true, 1)))
	}
	require.Empty(t, recs())
}

// TestSQLiteWALPath_IsTheFileSQLiteWrites: the task fsyncs the -wal file
// SQLite names for the main database, and refuses a database not in WAL mode.
func TestSQLiteWALPath_IsTheFileSQLiteWrites(t *testing.T) {
	ls, dbPath := walCrashTestStorage(t, "standard", nil)
	got, err := sqliteWALPath(ls.DB())
	require.NoError(t, err)
	a, err := os.Stat(got)
	require.NoError(t, err)
	b, err := os.Stat(dbPath + "-wal")
	require.NoError(t, err)
	require.True(t, os.SameFile(a, b), "%s is not %s-wal", got, dbPath)

	rollback, err := openSQLiteGorm(filepath.Join(t.TempDir(), "rollback.db") + "?_journal_mode=DELETE")
	require.NoError(t, err)
	t.Cleanup(func() {
		if sqlDB, err := rollback.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	_, err = sqliteWALPath(rollback)
	require.ErrorContains(t, err, `journal_mode is "delete", want wal`)
}
