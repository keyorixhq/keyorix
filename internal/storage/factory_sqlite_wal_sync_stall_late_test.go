package storage

// factory_sqlite_wal_sync_stall_late_test.go — a stalled fsync of the -wal
// file that comes back after its deadline (ADR-112 Amendment 8, note of
// 2026-12-26). Helpers: factory_sqlite_wal_sync_stall_test.go.

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestSQLiteWALSync_StalledFsyncReturningLate: what a stalled fsync does when
// it comes back, driven by hand on a second task (interval 10ms, deadline
// 30ms) over the store's tracker. A late success marks the commits it covered
// durable (their count was read before it began); a late failure was already
// counted as the stall and changes no counter. Both leave audit strict, and
// the next call may fsync again.
func TestSQLiteWALSync_StalledFsyncReturningLate(t *testing.T) {
	for _, tc := range []struct {
		name   string
		result error
	}{
		{"success", nil},
		{"failure", errors.New("injected late failure")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureWALSyncLog(t)
			ls, _ := walCrashTestStorage(t, "standard", withSyncInterval("5s"))
			tr := ls.SQLiteWALSyncTracker()
			walPath, err := sqliteWALPath(ls.DB())
			require.NoError(t, err)
			s := newSQLiteWALSyncer(walPath, 10*time.Millisecond, tr)
			gate := make(chan struct{})
			var calls atomic.Int64
			s.syncFile = func(string) error {
				if calls.Add(1) == 1 {
					<-gate
					return tc.result
				}
				return nil
			}
			ctx := context.Background()
			require.NoError(t, ls.LogAuditEvent(ctx, readAuditEvent("secret.read", true, 1)))
			target, pending := tr.Pending()
			require.True(t, pending)

			begun := time.Now()
			require.ErrorIs(t, s.syncIfPending(), errSQLiteWALSyncStalled)
			require.GreaterOrEqual(t, time.Since(begun), s.deadline(), "the stall is declared at the deadline, not before")
			require.True(t, tr.FailedClosedUntilRestart())
			require.ErrorIs(t, s.syncIfPending(), errSQLiteWALSyncStalled, "no second fsync while the first hangs")
			require.EqualValues(t, 1, calls.Load())
			st := s.status()
			require.EqualValues(t, 1, st.StallsTotal)
			require.EqualValues(t, 1, st.FailuresTotal)
			require.NotNil(t, st.StalledSince)

			close(gate)
			require.Eventually(t, func() bool { return s.inFlightSince.Load() == 0 }, 5*time.Second, time.Millisecond)
			st = s.status()
			require.Nil(t, st.StalledSince)
			require.EqualValues(t, 1, st.StallsTotal)
			require.EqualValues(t, 1, st.FailuresTotal, "the late return never counts the stall twice")
			require.True(t, st.FailedClosedToStrict)
			_, synced := tr.Counts()
			if tc.result == nil {
				require.EqualValues(t, 1, st.SyncsTotal)
				require.Zero(t, st.ConsecutiveFailures)
				require.Equal(t, target, synced, "a late success marks what it covered durable")
				require.Equal(t, 1, logs.count("the stalled fsync of the SQLite -wal file returned after"))
			} else {
				require.Zero(t, st.SyncsTotal)
				require.EqualValues(t, 1, st.ConsecutiveFailures)
				require.Less(t, synced, target, "a late failure marks nothing durable")
				require.Equal(t, 1, logs.count("injected late failure"))
				require.NoError(t, s.syncIfPending(), "the next call fsyncs again")
				require.EqualValues(t, 2, calls.Load())
				_, synced = tr.Counts()
				require.Equal(t, target, synced)
			}
			require.Equal(t, 1, logs.count(stallLogLine))
			requireChainValid(t, ls, 1)
		})
	}
}
