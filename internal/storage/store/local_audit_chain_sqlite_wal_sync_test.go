package store

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestSQLiteWALSyncTracker_PendingAndMarks pins the counting rules the -wal
// sync task relies on (ADR-112 Amendment 8, Decision 1): a NORMAL attempt is
// pending even when it reported an error, a FULL commit clears only what was
// counted before it began, a failed FULL commit clears nothing, and the
// synced count never moves backwards.
func TestSQLiteWALSyncTracker_PendingAndMarks(t *testing.T) {
	tr := newSQLiteWALSyncTracker()
	_, pending := tr.Pending()
	require.False(t, pending, "a new tracker has nothing pending (an idle database does no work)")

	tr.afterAuditCommit(true, tr.beforeAuditCommit(), nil)
	tr.afterAuditCommit(true, tr.beforeAuditCommit(), errors.New("commit reported an error"))
	target, pending := tr.Pending()
	require.True(t, pending)
	require.Equal(t, uint64(2), target, "a NORMAL attempt that reported an error may still be in the -wal file")

	// A FULL commit whose mark was read before the second NORMAL commit
	// clears only the first.
	tr2 := newSQLiteWALSyncTracker()
	tr2.afterAuditCommit(true, tr2.beforeAuditCommit(), nil)
	fullMark := tr2.beforeAuditCommit()
	tr2.afterAuditCommit(true, tr2.beforeAuditCommit(), nil)
	tr2.afterAuditCommit(false, fullMark, nil)
	committed, synced := tr2.Counts()
	require.Equal(t, uint64(2), committed)
	require.Equal(t, uint64(1), synced, "a FULL commit must not clear a NORMAL commit counted after its mark")

	tr2.afterAuditCommit(false, tr2.beforeAuditCommit(), errors.New("FULL commit failed"))
	_, synced = tr2.Counts()
	require.Equal(t, uint64(1), synced, "a failed FULL commit fsynced nothing")

	tr2.afterAuditCommit(false, tr2.beforeAuditCommit(), nil)
	_, pending = tr2.Pending()
	require.False(t, pending, "a FULL commit after every NORMAL one clears the pending state")

	tr2.MarkSynced(1)
	_, synced = tr2.Counts()
	require.Equal(t, uint64(2), synced, "MarkSynced never moves backwards")
}

// TestSQLiteWALSyncTracker_NilIsInert: a store without a read-audit connection
// has a nil tracker, and every call the commit path and Close make on it is a
// no-op, so strict and PostgreSQL stores are unchanged.
func TestSQLiteWALSyncTracker_NilIsInert(t *testing.T) {
	var tr *SQLiteWALSyncTracker
	require.Zero(t, tr.beforeAuditCommit())
	tr.afterAuditCommit(true, 0, nil)
	tr.afterAuditCommit(false, 0, nil)
	require.False(t, tr.FailedClosed())
	require.NoError(t, tr.stopTask())
}

// TestSQLiteWALSyncTracker_StopRunsOnce: Close stops the task through the
// tracker exactly once, and returns the stop function's error.
func TestSQLiteWALSyncTracker_StopRunsOnce(t *testing.T) {
	tr := newSQLiteWALSyncTracker()
	calls := 0
	tr.SetStop(func() error { calls++; return errors.New("final sync failed") })
	require.EqualError(t, tr.stopTask(), "final sync failed")
	require.NoError(t, tr.stopTask())
	require.Equal(t, 1, calls)
}
