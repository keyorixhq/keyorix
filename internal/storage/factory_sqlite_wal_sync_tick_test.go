package storage

// factory_sqlite_wal_sync_tick_test.go — a sync tick that is late or missing
// (ADR-112 Amendment 8, note of 2026-12-30). The loss bound of standard
// assumes the task ticks every audit_sync_interval; on a CPU-starved host its
// goroutine went 260ms without a tick (issue #6291) and nothing noticed. Now
// an audit batch that would commit on the NORMAL connection while the oldest
// pending NORMAL commit is older than the stall deadline commits on the FULL
// pool, until a tick completes on time.
//
// Logical clock, as in factory_sqlite_wal_sync_load_test.go: the tracker reads
// the test's clock, the task under test is ticked by hand, and the factory's
// own task gets the largest interval (5s of wall time, longer than a run), so
// nothing depends on the host scheduler. The store, the connections, the
// -wal file, the fsync and the commit path are the real ones.

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/auditsync"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// tickTestInterval is the interval of the task under test (logical time).
const tickTestInterval = 5 * time.Second

// tickTestStep is the logical time between two read audits.
const tickTestStep = time.Second

const (
	tickStallLogLine   = "SECURITY: storage: audit_sync_interval: a read audit committed on the synchronous=NORMAL connection has waited"
	tickRecoverLogLine = "SECURITY: storage: audit_sync_interval: the -wal sync task ticked on time again"
)

// tickTestRig is a factory-built store at standard whose tracker runs on a
// logical clock, and a task on that tracker driven by hand.
type tickTestRig struct {
	ls    *store.LocalStorage
	tr    *store.SQLiteWALSyncTracker
	task  *sqliteWALSyncer
	clock time.Time
	seen  func() []batchCommit
}

func newTickTestRig(t *testing.T) *tickTestRig {
	t.Helper()
	recordWALSyncs(t, nil)
	ls, _ := walCrashTestStorage(t, "standard", withSyncInterval("5s"))
	r := &tickTestRig{ls: ls, tr: ls.SQLiteWALSyncTracker(), clock: time.Now()}
	r.tr.SetClockForTest(func() time.Time { return r.clock })
	walPath, err := sqliteWALPath(ls.DB())
	require.NoError(t, err)
	r.task = newSQLiteWALSyncer(walPath, tickTestInterval, r.tr)
	// Arm on the logical clock with the interval of the task under test, as
	// startSQLiteWALSync does for the factory's own task.
	r.tr.ArmTickStall(tickTestInterval)
	r.seen = recordAuditBatchCommits(t)
	return r
}

// step advances the logical clock by one step and writes read audit k.
func (r *tickTestRig) step(t *testing.T, k int) {
	t.Helper()
	r.clock = r.clock.Add(tickTestStep)
	require.NoError(t, r.ls.LogAuditEvent(context.Background(), readAuditEvent("secret.read", true, k)))
}

// TestSQLiteWALSync_StalledTickFailsClosedToStrict: read audits every second,
// the task ticks on time for two intervals and then is withheld. Every batch
// stays NORMAL while the oldest pending one is within the stall deadline (four
// intervals); the first batch after it commits on the FULL pool, with one
// SECURITY line. A late tick does not bring NORMAL back; the next on-time tick
// does, with one SECURITY line.
func TestSQLiteWALSync_StalledTickFailsClosedToStrict(t *testing.T) {
	logs := captureWALSyncLog(t)
	r := newTickTestRig(t)
	deadline := store.SQLiteWALSyncTickStallIntervals * tickTestInterval
	stepsPerTick := int(tickTestInterval / tickTestStep)

	k := 0
	// Two intervals with on-time ticks (after the write of that step).
	for range 2 * stepsPerTick {
		k++
		r.step(t, k)
		if k%stepsPerTick == 0 {
			require.NoError(t, r.task.syncIfPending())
		}
	}
	// Withhold the tick. The oldest pending read audit is the next one, so
	// batches stay NORMAL until it is older than the deadline.
	firstPending := k + 1
	firstStrict := firstPending + int(deadline/tickTestStep) + 1
	for k < firstStrict {
		k++
		r.step(t, k)
	}
	got := r.seen()
	require.Len(t, got, k)
	for i := range firstStrict - 1 {
		require.True(t, got[i].normal, "read audit %d: within the stall deadline it stays on the NORMAL connection", i+1)
	}
	require.False(t, got[firstStrict-1].normal,
		"read audit %d: the oldest pending one has waited more than %s without a tick; this batch must commit on the FULL pool", firstStrict, deadline)
	require.Equal(t, sqliteSynchronousFull, got[firstStrict-1].synchronous)
	require.True(t, r.tr.FailedClosed())
	require.False(t, r.tr.FailedClosedUntilRestart(), "a tick stall lifts on its own; it is not the until-restart fail-closed")
	requireStatusNotFailedClosed(t, "during a tick stall")
	_, pending := r.tr.Pending()
	require.False(t, pending, "the FULL commit's fsync covered every pending NORMAL commit")
	require.Equal(t, 1, logs.count(tickStallLogLine), "one SECURITY line for the transition")

	// More batches while the task is still withheld: strict, no new line.
	for range 3 {
		k++
		r.step(t, k)
		require.False(t, r.seen()[k-1].normal, "read audit %d: strict until a tick completes on time", k)
	}
	require.Equal(t, 1, logs.count(tickStallLogLine), "one SECURITY line per transition, not per commit")

	// The task comes back late: that tick completes, but it is not on time.
	require.NoError(t, r.task.syncIfPending())
	k++
	r.step(t, k)
	require.False(t, r.seen()[k-1].normal, "a late tick does not bring NORMAL back")
	require.Zero(t, logs.count(tickRecoverLogLine))

	// One interval later: an on-time tick lifts the stall.
	for range stepsPerTick - 1 {
		k++
		r.step(t, k)
	}
	require.NoError(t, r.task.syncIfPending())
	require.False(t, r.tr.FailedClosed())
	require.Equal(t, 1, logs.count(tickRecoverLogLine), "one SECURITY line for the way back")
	requireStatusNotFailedClosed(t, "after the tick stall lifted")
	k++
	r.step(t, k)
	require.True(t, r.seen()[k-1].normal, "after an on-time tick read audits use the NORMAL connection again")
	require.Equal(t, 1, logs.count(tickStallLogLine))

	requireChainValid(t, r.ls, int64(k))
}

// requireStatusNotFailedClosed checks GET /system/info's reading:
// failed_closed_to_strict is the until-restart fail-closed only (its contract
// in auditsync.Status), so a tick stall, which lifts on its own, never sets it.
func requireStatusNotFailedClosed(t *testing.T, when string) {
	t.Helper()
	st := auditsync.Current()
	require.NotNil(t, st)
	require.False(t, st.FailedClosedToStrict, "%s: failed_closed_to_strict means strict until restart", when)
}

// TestSQLiteWALSync_HealthyTickNeverLeavesNormal: read audits every second
// for twelve intervals, the task ticked by hand every interval: no batch ever
// leaves the NORMAL connection and no SECURITY line is logged.
func TestSQLiteWALSync_HealthyTickNeverLeavesNormal(t *testing.T) {
	logs := captureWALSyncLog(t)
	r := newTickTestRig(t)
	stepsPerTick := int(tickTestInterval / tickTestStep)
	n := 12 * stepsPerTick
	for k := 1; k <= n; k++ {
		r.step(t, k)
		if k%stepsPerTick == 0 {
			require.NoError(t, r.task.syncIfPending())
		}
	}
	for i, c := range r.seen() {
		require.True(t, c.normal, "read audit %d left the NORMAL connection with the task ticking on time", i+1)
	}
	require.False(t, r.tr.FailedClosed())
	require.Zero(t, logs.count(tickStallLogLine))
	requireChainValid(t, r.ls, int64(n))
}

// TestSQLiteWALSync_TickStallDeadlineCoversOneFsyncDeadline pins the relation
// store.SQLiteWALSyncTickStallIntervals documents: one interval for the tick
// plus the deadline of one fsync. A commit that waits for two slow fsyncs in a
// row can still trip it with every tick on time
// (TestSQLiteWALSyncTracker_TickStallInFlightFsyncCanTrip, internal/storage/store).
func TestSQLiteWALSync_TickStallDeadlineCoversOneFsyncDeadline(t *testing.T) {
	require.Equal(t, sqliteWALSyncDeadlineIntervals+1, store.SQLiteWALSyncTickStallIntervals)
}
