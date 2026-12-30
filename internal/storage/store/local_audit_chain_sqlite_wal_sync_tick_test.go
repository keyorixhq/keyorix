package store

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// tickTracker returns an armed tracker on a logical clock and the function
// that advances it.
func tickTracker(interval time.Duration) (*SQLiteWALSyncTracker, func(time.Duration)) {
	tr := newSQLiteWALSyncTracker()
	now := time.Unix(1_700_000_000, 0)
	tr.SetClockForTest(func() time.Time { return now })
	tr.ArmTickStall(interval)
	return tr, func(d time.Duration) { now = now.Add(d) }
}

// tickSync is what the task does on a tick: fsync (here: nothing) and mark
// the committed count read before it, then report the completed tick.
func tickSync(tr *SQLiteWALSyncTracker) {
	if target, pending := tr.Pending(); pending {
		tr.MarkSynced(target)
	}
	tr.TickCompleted()
}

// TestSQLiteWALSyncTracker_TickStall pins the rules of tick-stall detection:
// a pending NORMAL commit older than the deadline makes FailedClosed true
// (and only that, not the until-restart flag), a FULL commit clearing the
// pending state does not lift it, a late tick does not lift it, the next
// on-time tick does, and an unarmed tracker never stalls.
func TestSQLiteWALSyncTracker_TickStall(t *testing.T) {
	const interval = 100 * time.Millisecond
	deadline := SQLiteWALSyncTickStallIntervals * interval
	tr, advance := tickTracker(interval)

	tr.afterAuditCommit(true, tr.beforeAuditCommit(), nil)
	advance(deadline)
	require.False(t, tr.FailedClosed(), "exactly at the deadline is still on time")
	advance(time.Millisecond)
	require.True(t, tr.FailedClosed(), "the oldest pending NORMAL commit is past the deadline")
	require.False(t, tr.FailedClosedUntilRestart())

	tr.afterAuditCommit(false, tr.beforeAuditCommit(), nil) // the batch went FULL
	_, pending := tr.Pending()
	require.False(t, pending)
	require.True(t, tr.FailedClosed(), "a FULL commit is not a tick: strict until a tick completes on time")

	advance(time.Millisecond)
	tickSync(tr) // late: more than the deadline since arming
	require.True(t, tr.FailedClosed(), "a late tick does not lift the stall")
	advance(interval)
	tickSync(tr)
	require.False(t, tr.FailedClosed(), "an on-time tick lifts it")

	// A commit the tick covered is not pending any more, however old.
	tr.afterAuditCommit(true, tr.beforeAuditCommit(), nil)
	advance(interval)
	tickSync(tr)
	advance(10 * deadline)
	require.False(t, tr.FailedClosed(), "nothing pending: an idle database never stalls")

	// The until-restart fail-closed is not lifted by an on-time tick.
	tr.FailClosedToStrict()
	tickSync(tr)
	require.True(t, tr.FailedClosed())
	require.True(t, tr.FailedClosedUntilRestart())

	unarmed := newSQLiteWALSyncTracker()
	clock := time.Unix(1_700_000_000, 0)
	unarmed.SetClockForTest(func() time.Time { return clock })
	unarmed.afterAuditCommit(true, unarmed.beforeAuditCommit(), nil)
	clock = clock.Add(time.Hour)
	require.False(t, unarmed.FailedClosed(), "without ArmTickStall (no sync task) there is no tick to be late")
}

// TestSQLiteWALSyncTracker_TickStallSkipsCoveredCommit: a NORMAL commit whose
// count a fsync already marked (the task read the count between the commit
// and its notePending) is not recorded, so it can never look pending later.
func TestSQLiteWALSyncTracker_TickStallSkipsCoveredCommit(t *testing.T) {
	const interval = 100 * time.Millisecond
	tr, advance := tickTracker(interval)
	n := tr.committed.Add(1)
	tr.MarkSynced(n)
	tr.notePending(n)
	tr.afterAuditCommit(true, tr.beforeAuditCommit(), nil)
	tickSync(tr)
	advance(time.Hour)
	require.False(t, tr.FailedClosed())
	require.Empty(t, tr.pendAt)
}

// TestSQLiteWALSyncTracker_TickStallInFlightFsyncCanTrip pins the known limit
// of the four-interval deadline (REVIEW-6348-DEEP-3 L1): commit B lands just
// after tick k read Pending, so it waits for tick k's fsync and then for tick
// k+1's. With both fsyncs within their three-interval deadline and every tick
// on time, B is older than four intervals before the second fsync returns.
// That trips the stall (toward strict), and the on-time tick after it lifts it.
func TestSQLiteWALSyncTracker_TickStallInFlightFsyncCanTrip(t *testing.T) {
	const interval = 100 * time.Millisecond
	slowFsync := 29 * interval / 10 // within the 3-interval fsync deadline
	tr, advance := tickTracker(interval)

	advance(interval)
	tr.afterAuditCommit(true, tr.beforeAuditCommit(), nil) // A
	targetK, pending := tr.Pending()                       // tick k
	require.True(t, pending)
	advance(time.Millisecond)
	tr.afterAuditCommit(true, tr.beforeAuditCommit(), nil) // B, not in targetK
	advance(slowFsync)
	tr.MarkSynced(targetK)
	tr.TickCompleted() // on time
	require.False(t, tr.FailedClosed())

	targetK1, pending := tr.Pending() // tick k+1, delivered at once by the ticker
	require.True(t, pending)
	advance(12 * interval / 10)
	require.True(t, tr.FailedClosed(), "B waited for two in-flight fsyncs: past the deadline with every tick on time")
	require.False(t, tr.FailedClosedUntilRestart())

	advance(slowFsync - 12*interval/10)
	tr.MarkSynced(targetK1)
	tr.TickCompleted() // on time again
	require.False(t, tr.FailedClosed(), "the next on-time tick lifts it")
}

// TestSQLiteWALSyncTracker_TickStallNilIsInert: the new calls are no-ops on
// the nil tracker of a store without a read-audit connection.
func TestSQLiteWALSyncTracker_TickStallNilIsInert(t *testing.T) {
	var tr *SQLiteWALSyncTracker
	tr.ArmTickStall(time.Second)
	tr.TickCompleted()
	require.False(t, tr.FailedClosedUntilRestart())
	require.False(t, tr.FailedClosed())
}
