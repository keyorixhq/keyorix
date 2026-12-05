// local_audit_chain_sqlite_wal_sync.go — which synchronous=NORMAL audit commits
// are not yet known to be durable, on SQLite at audit_durability standard
// (ADR-112 Amendment 8, Decision 1). Tracking only: the task that syncs them
// lives in internal/storage (factory_sqlite_wal_sync.go) and never calls into
// the commit path.
package store

import (
	"sync"
	"sync/atomic"
)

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

	stopMu sync.Mutex
	stop   func() error
}

// newSQLiteWALSyncTracker returns a tracker with nothing pending.
func newSQLiteWALSyncTracker() *SQLiteWALSyncTracker {
	return &SQLiteWALSyncTracker{}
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
		t.committed.Add(1)
		return
	}
	if err == nil {
		t.MarkSynced(mark)
	}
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
		if target <= cur || t.synced.CompareAndSwap(cur, target) {
			return
		}
	}
}

// Counts returns the NORMAL commits counted so far and how many of them are
// known to be durable.
func (t *SQLiteWALSyncTracker) Counts() (committed, synced uint64) {
	return t.committed.Load(), t.synced.Load()
}

// FailClosedToStrict stops every later audit batch from using the NORMAL
// connection, until the process restarts. The sync task calls it after
// repeated sync failures: if the -wal file cannot be synced, NORMAL commits
// would have no bound at all, and a FULL commit fails loudly instead.
func (t *SQLiteWALSyncTracker) FailClosedToStrict() {
	t.failedClosed.Store(true)
}

// FailedClosed reports whether FailClosedToStrict has been called. nil-safe.
func (t *SQLiteWALSyncTracker) FailedClosed() bool {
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
