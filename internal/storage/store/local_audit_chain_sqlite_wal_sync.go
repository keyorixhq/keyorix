// local_audit_chain_sqlite_wal_sync.go — which synchronous=NORMAL audit commits
// are not yet known to be durable, on SQLite at audit_durability standard
// (ADR-112 Amendment 8, Decision 1). Tracking only: the task that syncs them
// lives in internal/storage (factory_sqlite_wal_sync.go) and never calls into
// the commit path.
package store

import (
	"log"
	"sync"
	"sync/atomic"
	"time"
)

// SQLiteWALSyncTickStallIntervals is how many audit_sync_interval periods the
// oldest pending NORMAL commit may wait for the sync task before audit fails
// closed to strict (ADR-112 Amendment 8, note of 2026-12-30): one interval
// for its tick to come plus the three intervals one fsync may take
// (sqliteWALSyncDeadlineIntervals in internal/storage, which pins the
// relation). A tick that is late or missing (a starved scheduler, a stuck task
// goroutine) reaches it. So can a commit made just after a tick read Pending
// when that tick's fsync and the next one each take most of their deadline:
// it waits for both, up to about six intervals with every tick on time
// (TestSQLiteWALSyncTracker_TickStallInFlightFsyncCanTrip). That errs toward
// strict, until the next on-time tick.
const SQLiteWALSyncTickStallIntervals = 4

// pendingNormalCommit is one NORMAL commit not yet known to be durable: its
// number in the committed count and when it was counted (sinceBase).
type pendingNormalCommit struct {
	n  uint64
	at int64
}

// SQLiteWALSyncTracker counts the audit batches committed on the read-audit
// connection (ls.sqliteReadAuditDB) and how many of them are known to be on
// disk. Both counters only grow; the batches that may still be lost to an OS
// crash or power loss are exactly those numbered (synced, committed].
//
// A batch becomes known-durable in one of two ways, both an fsync of the one
// -wal file that every commit appends to in commit order:
//   - the sync task fsyncs the file and calls MarkSynced with the committed
//     count it read BEFORE the fsync started;
//   - a later audit batch commits on the FULL pool: SQLite fsyncs the -wal file
//     at that commit, after its own frames, so every frame before it is
//     durable too (Amendment 7, "One log, appended in commit order"). The
//     batch's mark is read before its transaction begins, so it never covers a
//     NORMAL commit that came after it.
//
// Both rules can only undercount what is durable (an extra fsync), never
// overcount: a NORMAL attempt is counted even when it reports an error,
// because a commit can reach the -wal file and still return one.
//
// Non-audit FULL commits (secret mutations on the shared pool) do not clear
// the pending state: this tracker is not on that path, by design. Their fsync
// still makes earlier NORMAL frames durable; the task then issues one fsync
// of an already-clean file, which costs almost nothing.
type SQLiteWALSyncTracker struct {
	committed atomic.Uint64
	synced    atomic.Uint64
	// failedClosed is set by the sync task after repeated sync failures. From
	// then on auditBatchDB sends every batch to the FULL pool: the server runs
	// audit at strict until it restarts (see FailClosedToStrict).
	failedClosed atomic.Bool

	// Tick-stall detection (ArmTickStall). The sync task cannot notice that
	// its own tick is late, so the commit path checks it: FailedClosed reports
	// true while the oldest pending NORMAL commit is older than tickStall,
	// until a tick completes on time (TickCompleted). 0 = not armed.
	tickStall  atomic.Int64 // nanoseconds
	lastTickAt atomic.Int64 // sinceBase of the last completed tick
	tickStuck  atomic.Bool
	// now is the tracker's clock: time.Now, or a test's logical clock
	// (SetClockForTest, set before the tracker is used). Times are kept as
	// offsets from base (sinceBase), so time.Now's monotonic reading is used
	// and a step of the wall clock neither hides nor fakes a stall.
	now  func() time.Time
	base time.Time
	// pendMu guards pendAt: the NORMAL commits counted since arming and not
	// yet known durable, oldest first. Never held across I/O.
	pendMu sync.Mutex
	pendAt []pendingNormalCommit

	stopMu sync.Mutex
	stop   func() error
}

// newSQLiteWALSyncTracker returns a tracker with nothing pending.
func newSQLiteWALSyncTracker() *SQLiteWALSyncTracker {
	return &SQLiteWALSyncTracker{now: time.Now, base: time.Now()}
}

// sinceBase is the tracker's clock as nanoseconds since base.
func (t *SQLiteWALSyncTracker) sinceBase() int64 {
	return int64(t.now().Sub(t.base))
}

// beforeAuditCommit returns the mark a FULL batch passes to afterAuditCommit:
// the NORMAL commits counted before its transaction begins. nil-safe.
func (t *SQLiteWALSyncTracker) beforeAuditCommit() uint64 {
	if t == nil {
		return 0
	}
	return t.committed.Load()
}

// afterAuditCommit records one commitBatchAttemptTx attempt. A NORMAL attempt
// is counted whatever err says; a FULL one clears everything up to mark, but
// only when it committed. nil-safe.
func (t *SQLiteWALSyncTracker) afterAuditCommit(normal bool, mark uint64, err error) {
	if t == nil {
		return
	}
	if normal {
		n := t.committed.Add(1)
		if t.tickStall.Load() > 0 {
			t.notePending(n)
		}
		return
	}
	if err == nil {
		t.MarkSynced(mark)
	}
}

// notePending records when NORMAL commit n was counted. A commit a fsync
// already covered (MarkSynced ran between its count and this call) is not
// recorded: MarkSynced trims under pendMu after it moves synced, so either
// this call sees the new synced count or the trim runs after it.
func (t *SQLiteWALSyncTracker) notePending(n uint64) {
	t.pendMu.Lock()
	defer t.pendMu.Unlock()
	if n <= t.synced.Load() {
		return
	}
	t.pendAt = append(t.pendAt, pendingNormalCommit{n: n, at: t.sinceBase()})
}

// trimPending drops the recorded commits up to synced. Caller holds pendMu.
func (t *SQLiteWALSyncTracker) trimPending() {
	synced := t.synced.Load()
	i := 0
	for i < len(t.pendAt) && t.pendAt[i].n <= synced {
		i++
	}
	t.pendAt = t.pendAt[i:]
}

// Pending returns the committed count to pass to MarkSynced after a
// successful fsync, and whether any NORMAL commit is not yet known to be
// durable. An idle database reports false, so the task does no work.
func (t *SQLiteWALSyncTracker) Pending() (target uint64, pending bool) {
	target = t.committed.Load()
	return target, target > t.synced.Load()
}

// MarkSynced records that every NORMAL commit up to target is durable. It
// never moves the synced count backwards.
func (t *SQLiteWALSyncTracker) MarkSynced(target uint64) {
	for {
		cur := t.synced.Load()
		if target <= cur {
			return
		}
		if t.synced.CompareAndSwap(cur, target) {
			break
		}
	}
	t.pendMu.Lock()
	t.trimPending()
	t.pendMu.Unlock()
}

// ArmTickStall starts tick-stall detection for a task that ticks every
// interval: from now on, an audit batch that would commit on the NORMAL
// connection while the oldest pending NORMAL commit is older than
// SQLiteWALSyncTickStallIntervals intervals commits on the FULL pool instead
// (FailedClosed). The sync task calls it once, before its first tick. nil-safe.
func (t *SQLiteWALSyncTracker) ArmTickStall(interval time.Duration) {
	if t == nil || interval <= 0 {
		return
	}
	t.lastTickAt.Store(t.sinceBase())
	t.tickStall.Store(int64(SQLiteWALSyncTickStallIntervals * interval))
}

// TickCompleted records that the sync task finished a tick: nothing was
// pending, or its fsync returned success within the fsync deadline. A tick
// that follows the previous completed one within the stall deadline is on
// time, and only an on-time tick lifts a tick stall: the first, late tick
// after a stall does not, so NORMAL comes back one healthy tick later.
// nil-safe.
func (t *SQLiteWALSyncTracker) TickCompleted() {
	if t == nil {
		return
	}
	d := t.tickStall.Load()
	if d == 0 {
		return
	}
	now := t.sinceBase()
	prev := t.lastTickAt.Swap(now)
	if now-prev > d || !t.tickStuck.Load() {
		return
	}
	if t.tickStuck.CompareAndSwap(true, false) {
		log.Print("SECURITY: storage: audit_sync_interval: the -wal sync task ticked on time again; successful " +
			"read audits commit on the synchronous=NORMAL connection again (ADR-112 Amendment 8)")
	}
}

// tickStalled reports whether the sync task's tick is late: set when the
// oldest pending NORMAL commit is older than the stall deadline, and kept
// until TickCompleted sees an on-time tick. It logs one SECURITY line when it
// becomes set.
func (t *SQLiteWALSyncTracker) tickStalled() bool {
	if t.tickStuck.Load() {
		return true
	}
	d := t.tickStall.Load()
	if d == 0 {
		return false
	}
	t.pendMu.Lock()
	t.trimPending()
	havePending := len(t.pendAt) > 0
	var oldest int64
	if havePending {
		oldest = t.pendAt[0].at
	}
	t.pendMu.Unlock()
	if !havePending {
		return false
	}
	age := t.sinceBase() - oldest
	if age <= d {
		return false
	}
	if t.tickStuck.CompareAndSwap(false, true) {
		log.Printf("SECURITY: storage: audit_sync_interval: a read audit committed on the synchronous=NORMAL "+
			"connection has waited %s for the -wal sync task (stall deadline %s, %d intervals): its tick is late "+
			"or missing (a starved scheduler?); audit commits now wait for their own disk sync (strict) until the "+
			"task ticks on time again (ADR-112 Amendment 8)",
			time.Duration(age).Round(time.Millisecond), time.Duration(d), SQLiteWALSyncTickStallIntervals)
	}
	return true
}

// SetClockForTest replaces the tracker's clock with now (a logical clock).
// Test-only, exported for internal/storage's factory-level tests; call it
// before the tracker is used.
func (t *SQLiteWALSyncTracker) SetClockForTest(now func() time.Time) {
	t.now = now
	t.base = now()
}

// Counts returns the NORMAL commits counted so far and how many of them are
// known to be durable.
func (t *SQLiteWALSyncTracker) Counts() (committed, synced uint64) {
	return t.committed.Load(), t.synced.Load()
}

// FailClosedToStrict stops every later audit batch from using the NORMAL
// connection, until the process restarts (FailedClosedUntilRestart). The sync task calls it after
// repeated sync failures: if the -wal file cannot be synced, NORMAL commits
// would have no bound at all, and a FULL commit fails loudly instead.
func (t *SQLiteWALSyncTracker) FailClosedToStrict() {
	t.failedClosed.Store(true)
}

// FailedClosed reports whether audit batches must not use the NORMAL
// connection now: FailClosedToStrict has been called, or the sync task's tick
// is stalled (tickStalled). auditBatchDB asks it before every batch. nil-safe.
func (t *SQLiteWALSyncTracker) FailedClosed() bool {
	if t == nil {
		return false
	}
	return t.failedClosed.Load() || t.tickStalled()
}

// FailedClosedUntilRestart reports whether FailClosedToStrict has been
// called; unlike FailedClosed it ignores a tick stall, which lifts on its own.
// nil-safe.
func (t *SQLiteWALSyncTracker) FailedClosedUntilRestart() bool {
	return t != nil && t.failedClosed.Load()
}

// SetStop registers the function LocalStorage.Close calls to stop the sync
// task (with its final sync) before it closes any connection.
func (t *SQLiteWALSyncTracker) SetStop(stop func() error) {
	t.stopMu.Lock()
	defer t.stopMu.Unlock()
	t.stop = stop
}

// stopTask runs the registered stop function once. nil-safe.
func (t *SQLiteWALSyncTracker) stopTask() error {
	if t == nil {
		return nil
	}
	t.stopMu.Lock()
	stop := t.stop
	t.stop = nil
	t.stopMu.Unlock()
	if stop == nil {
		return nil
	}
	return stop()
}

// SQLiteWALSyncTracker returns this store's tracker, nil when the store has
// no read-audit connection (strict, PostgreSQL, in-memory SQLite).
func (ls *LocalStorage) SQLiteWALSyncTracker() *SQLiteWALSyncTracker {
	return ls.sqliteWALSync
}
