package storage

// factory_sqlite_wal_sync_load_test.go — the loss bound of SQLite
// audit_durability standard under sustained load (ADR-112 Amendment 8,
// Decision 1; report FABLE-INFOSEC-R120-1, F4). The idle-shape tests write a
// few rows and wait; this one writes a read audit every 10ms across many
// intervals and cuts power (simulated, as in
// factory_sqlite_wal_sync_crash_test.go) at every 50ms and just before every
// sync tick.
//
// The run is on a LOGICAL clock. An earlier version compared wall-clock
// acknowledgement times with the wall-clock end of each fsync, allowing
// interval + 100ms; on a host with no spare CPU the sync goroutine went
// 260ms without a tick (the fsyncs themselves took 1-5ms) and the bound failed
// in the merge queue (issue #6291). That scheduler delay is real and no guard
// covers it: the stall deadline bounds one fsync (TestSQLiteWALSync_HungFsyncFails
// ClosedWithinTheDeadline), not a tick that never arrives, and nothing measures
// or fails closed on tick lateness (a declared Not-covered gap in
// INV-STORAGE-sqlite-wal-sync-bounds-normal-tail). This test deliberately leaves
// it out because it depends on the host. Here the test is the clock: it writes a
// row, advances logical time by 10ms, and calls the task's own syncIfPending at
// each tick, so the bound, which assumes the task ticks on time, is asserted
// with no slack and cannot depend on the scheduler. What
// stays physical is everything the bound rests on: the factory-built store, the
// real -wal file, the real fsync, the tracker and WAL recovery of the crash
// image.

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// walLossStep is the logical time between two read audits.
const walLossStep = 10 * time.Millisecond

// walLossSteps is how many read audits one run writes: 1.3s of logical time.
const walLossSteps = 130

// walLossRun is what powerCutLossRun measured.
type walLossRun struct {
	acked      int
	taskSyncs  int
	maxLost    int           // most read audits lost at one cut
	maxAge     time.Duration // longest the oldest lost read audit had been acknowledged at a cut
	cutsLogged string        // "logical-ms:lost" per cut
}

// powerCutLossRun writes one FULL row, then a successful read audit every
// walLossStep for walLossSteps steps on a store the factory built at standard,
// and runs the sync task by hand every tickEvery of logical time (after the
// write of that step). Just before each tick, and at every 50ms, it cuts power:
// the crash image is the database file plus the -wal file cut at the largest
// prefix an fsync had covered by then (the FULL commit's, or a task fsync that
// had returned). At every cut it requires that the FULL row survives, that the
// recovered chain verifies and that the survivors are exactly the oldest
// acknowledged read audits in order, and returns the measured loss for the
// caller to bound.
func powerCutLossRun(t *testing.T, interval, tickEvery time.Duration) walLossRun {
	t.Helper()
	// Every fsync of every task created below is recorded. The factory's own task
	// gets the largest interval allowed (5s), far longer than a run, and the task
	// under test is a second one on the same tracker, driven by hand. Should the
	// factory's task ever tick on a very slow host, its fsync is a real fsync of
	// the same file: the model counts it as durable, which can only shrink the
	// loss, so it cannot hide a late tick of the task under test.
	syncs := recordWALSyncs(t, nil)
	ls, dbPath := walCrashTestStorage(t, "standard", withSyncInterval("5s"))
	ctx := context.Background()
	resetWAL(t, ls, dbPath)
	full := readAuditEvent("secret.updated", true, 0)
	require.NoError(t, ls.LogAuditEvent(ctx, full))
	fullDurable := walSize(t, dbPath)

	tr := ls.SQLiteWALSyncTracker()
	walPath, err := sqliteWALPath(ls.DB())
	require.NoError(t, err)
	task := newSQLiteWALSyncer(walPath, interval, tr)

	type ack struct {
		at   time.Duration
		desc string
	}
	var acks []ack
	last := fullDurable
	var res walLossRun
	var line []string

	cutAt := func(now time.Duration) {
		t.Helper()
		survivors := recoverCrashImage(t, crashImage(t, dbPath, durableWALBytes(fullDurable, syncs())))
		require.NotEmpty(t, survivors)
		require.Equal(t, full.Description, survivors[0], "cut at %s: the FULL row must survive", now)
		kept := len(survivors) - 1
		for i, d := range survivors[1:] {
			require.Equal(t, acks[i].desc, d, "cut at %s: survivors must be the oldest read audits, in order", now)
		}
		lost := len(acks) - kept
		if lost > 0 {
			res.maxAge = max(res.maxAge, now-acks[kept].at)
		}
		res.maxLost = max(res.maxLost, lost)
		line = append(line, fmt.Sprintf("%d:%d", now.Milliseconds(), lost))
	}

	for k := 1; k <= walLossSteps; k++ {
		now := time.Duration(k) * walLossStep
		ev := readAuditEvent("secret.read", true, k)
		require.NoError(t, ls.LogAuditEvent(ctx, ev))
		acks = append(acks, ack{at: now, desc: ev.Description})
		sz := walSize(t, dbPath)
		require.Greater(t, sz, last, "the -wal file must only grow (no checkpoint restart) for the prefix model")
		last = sz

		tick := now%tickEvery == 0
		if tick || now%(50*time.Millisecond) == 0 {
			cutAt(now) // before this step's tick: the worst moment for the oldest unsynced row
		}
		if tick {
			require.NoError(t, task.syncIfPending())
		}
	}
	require.False(t, tr.FailedClosed(), "the task failed closed during the run; the cut model counts only task fsyncs")
	require.NotEmpty(t, syncs(), "the task must have synced during the run")
	res.acked, res.taskSyncs, res.cutsLogged = len(acks), len(syncs()), strings.Join(line, " ")
	return res
}

// TestSQLiteWALSync_PowerCutUnderSustainedLoadLosesAtMostOneInterval: a task
// that ticks every audit_sync_interval leaves no read audit unsynced for longer
// than one interval, with no slack, at every simulated cut (see
// powerCutLossRun). Logical clock: the bound does not depend on the host.
func TestSQLiteWALSync_PowerCutUnderSustainedLoadLosesAtMostOneInterval(t *testing.T) {
	for _, interval := range []time.Duration{100 * time.Millisecond, 500 * time.Millisecond} {
		t.Run(interval.String(), func(t *testing.T) {
			res := powerCutLossRun(t, interval, interval)
			require.NotZero(t, res.maxLost, "no cut found a lost row: the run does not exercise the window")
			// Deterministic on the logical clock: the cut before a tick sees the
			// oldest unsynced row one step short of a full interval. A sync that
			// leaves out the newest commit would give exactly the interval.
			require.Equal(t, interval-walLossStep, res.maxAge,
				"the oldest lost read audit had been acknowledged %s at a cut (interval %s)", res.maxAge, interval)
			t.Logf("interval=%s acked=%d task_fsyncs=%d max_lost_rows=%d max_age_of_oldest_lost=%s cuts(ms:lost)=%s",
				interval, res.acked, res.taskSyncs, res.maxLost, res.maxAge, res.cutsLogged)
		})
	}
}

// TestSQLiteWALSync_PowerCutLossBoundFailsWhenTheTaskTicksLate is the control
// for the test above: the same run with a task that ticks every TWO intervals
// must exceed the one-interval bound, so the bound is watched failing and is
// not vacuous.
func TestSQLiteWALSync_PowerCutLossBoundFailsWhenTheTaskTicksLate(t *testing.T) {
	for _, interval := range []time.Duration{100 * time.Millisecond, 500 * time.Millisecond} {
		t.Run(interval.String(), func(t *testing.T) {
			res := powerCutLossRun(t, interval, 2*interval)
			require.Greater(t, res.maxAge, interval,
				"a task ticking every %s must lose rows older than one interval (%s); the bound would not catch it", 2*interval, interval)
		})
	}
}
