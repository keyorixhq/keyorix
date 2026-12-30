// factory_sqlite_wal_sync.go — the task that bounds SQLite standard's loss
// window (ADR-112 Amendment 8, Decision 1).
//
// At storage.database.audit_durability standard on SQLite, batches of
// successful read audits commit on a synchronous=NORMAL connection: their WAL
// frames are written without an fsync (factory_sqlite_read_audit.go,
// Amendment 7). Without this task they become durable only at the next FULL
// commit or checkpoint, which on a read-only workload may never come. The task
// fsyncs the -wal file at most every audit_sync_interval, and only when the
// store's SQLiteWALSyncTracker reports a NORMAL commit not yet known to be
// durable, so an idle database does no work.
//
// MECHANISM: an fsync of the -wal file, not a PASSIVE checkpoint. The proof
// that it cannot reorder rows, open a gap or fork the chain is Amendment 7's
// WAL-prefix argument:
//
//  1. Every commit, on either connection, appends its frames to the one -wal
//     file after the frames of every earlier commit (one write lock, one log).
//  2. fsync acts on the file, not on a range or a connection: when it returns,
//     every byte written to the file before it was called is on disk. The task
//     reads the tracker's committed count BEFORE the fsync and marks only that
//     many as synced, so every commit it marks had written its frames before
//     the fsync began. This is the same fsync SQLite itself issues for a FULL
//     commit, on the same file.
//  3. Recovery replays the WAL up to the last valid commit frame (cumulative
//     checksums and salt) and drops the rest, so what survives a crash is the
//     state after a prefix of the commits, with or without this task. The task
//     only moves the point below which nothing can be lost; it writes nothing,
//     so it cannot change the order or content of any frame.
//
// Why not a PASSIVE checkpoint: SQLite syncs the WAL inside a checkpoint only
// when the checkpoint can backfill at least one frame. A reader holding an old
// snapshot (any read transaction on the shared pool) or a busy read-mark lock
// makes a PASSIVE checkpoint return without syncing anything, so it gives no
// bound exactly when the server is busiest. It also writes pages into the
// database file and fsyncs that too, which is more I/O than the bound needs.
//
// The task never runs on the commit path: it holds no audit chain lock, no
// SQLite lock and no connection, and a commit never waits for it. On repeated
// failure, or on one fsync that does not return within three intervals, it
// fails closed to strict (see syncIfPending).
package storage

import (
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/auditsync"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// sqliteWALSyncFailClosedAfter is how many consecutive failed fsyncs move the
// server's audit to strict: from then on every audit batch commits on the
// synchronous=FULL pool until the process restarts. One failure is logged and
// retried at the next tick; a FULL commit meanwhile still fails loudly if the
// disk is really gone.
const sqliteWALSyncFailClosedAfter = 3

// sqliteWALSyncDeadlineIntervals is how many intervals one fsync may take
// before it counts as stalled (ADR-112 Amendment 8, note of 2026-12-26). A
// disk that hangs instead of failing would otherwise leave the window
// unbounded with no error at all, so a stall fails closed to strict at once:
// the direction sqliteWALSyncFailClosedAfter failures already take.
const sqliteWALSyncDeadlineIntervals = 3

// errSQLiteWALSyncStalled is returned while an fsync that passed its deadline
// has not come back: the task starts no second fsync behind it.
var errSQLiteWALSyncStalled = errors.New("an earlier fsync of the SQLite -wal file has not returned")

var (
	sqliteWALSyncsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "keyorix_audit_wal_syncs_total",
		Help: "Successful fsyncs of the SQLite -wal file by the audit_sync_interval task (audit_durability standard on SQLite only).",
	})
	sqliteWALSyncFailuresTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "keyorix_audit_wal_sync_failures_total",
		Help: "Failed fsyncs of the SQLite -wal file by the audit_sync_interval task, stalls included; three in a row, or one stall, move audit to strict until restart.",
	})
	sqliteWALSyncStallsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "keyorix_audit_wal_sync_stalls_total",
		Help: "Fsyncs of the SQLite -wal file by the audit_sync_interval task that did not return within three intervals; each moves audit to strict until restart.",
	})
)

// sqliteWALSyncer is the task. Its counters are atomics, so a status reader
// (GET /system/info) never waits for an fsync, and no lock is held while an
// fsync runs. One reading may mix two moments (a count and a time from either
// side of one sync); each field on its own is exact.
type sqliteWALSyncer struct {
	walPath  string
	interval time.Duration
	tracker  *store.SQLiteWALSyncTracker
	// syncFile fsyncs the file at path (sqliteWALSyncFile when created).
	syncFile func(path string) error

	// inFlightSince is the UnixNano start of the fsync now running, 0 when
	// none runs. It is also the guard that keeps fsyncs from overlapping.
	inFlightSince atomic.Int64
	syncs         atomic.Uint64
	failures      atomic.Uint64
	stalls        atomic.Uint64
	consecutive   atomic.Uint64
	lastSyncAt    atomic.Int64 // UnixNano, 0 before the first
	lastFailureAt atomic.Int64 // UnixNano, 0 before the first

	stopOnce sync.Once
	stopErr  error
	cancel   chan struct{}
	done     chan struct{}
}

// fsyncFile opens path read-only, fsyncs it and closes it. It opens the file
// by name every time rather than keeping a descriptor, so it always syncs the
// -wal file SQLite is writing now. Go's File.Sync is fsync(2) on Linux and
// F_FULLFSYNC on macOS, at least as strong as SQLite's own FULL commit.
// SQLite takes no POSIX lock on the -wal file (its locks are on the database
// and -shm files), so closing this descriptor releases nothing of SQLite's.
func fsyncFile(path string) error {
	f, err := os.Open(path) // #nosec G304 -- the -wal file of the operator-configured database, as SQLite itself names it
	if err != nil {
		return err
	}
	syncErr := f.Sync()
	return errors.Join(syncErr, f.Close())
}

// sqliteWALSyncFile is the fsync every new task uses: fsyncFile, replaced
// only by tests that record or fail it.
var sqliteWALSyncFile = fsyncFile

// newSQLiteWALSyncer returns a stopped task.
func newSQLiteWALSyncer(walPath string, interval time.Duration, tracker *store.SQLiteWALSyncTracker) *sqliteWALSyncer {
	return &sqliteWALSyncer{
		walPath:  walPath,
		interval: interval,
		tracker:  tracker,
		syncFile: sqliteWALSyncFile,
		cancel:   make(chan struct{}),
		done:     make(chan struct{}),
	}
}

// start runs the task on a ticker of s.interval.
func (s *sqliteWALSyncer) start() {
	ticker := time.NewTicker(s.interval)
	go func() {
		defer ticker.Stop()
		s.run(ticker.C)
	}()
}

// run syncs on every tick until stop. Tests drive it with their own channel.
func (s *sqliteWALSyncer) run(tick <-chan time.Time) {
	defer close(s.done)
	for {
		select {
		case <-s.cancel:
			return
		case <-tick:
			_ = s.syncIfPending()
		}
	}
}

// stop ends the task and runs one final sync, so a clean shutdown leaves
// nothing pending. LocalStorage.Close calls it before it closes any
// connection. It returns the final sync's error; later calls return the same.
// It waits at most two deadlines (a tick's sync, then the final one), and not
// at all for an fsync that already stalled: Close then reports that the rows
// since the last sync may not be durable instead of hanging with the disk.
func (s *sqliteWALSyncer) stop() error {
	s.stopOnce.Do(func() {
		close(s.cancel)
		<-s.done
		if err := s.syncIfPending(); err != nil {
			s.stopErr = fmt.Errorf("audit_sync_interval: final sync of the SQLite -wal file at shutdown: %w; "+
				"read-audit rows committed since the last sync may not be durable", err)
		}
	})
	return s.stopErr
}

// deadline is how long one fsync may take before it counts as stalled.
func (s *sqliteWALSyncer) deadline() time.Duration {
	return sqliteWALSyncDeadlineIntervals * s.interval
}

// syncIfPending fsyncs the -wal file when the tracker reports a NORMAL commit
// not yet known to be durable, and does nothing otherwise. It returns within
// the deadline whatever the disk does.
//
// On failure nothing is marked synced: the commits stay pending, the next tick
// tries again, and no audit row is dropped or reordered (the task never
// touches a row). Each failure logs an ERROR and counts in
// keyorix_audit_wal_sync_failures_total and GET /system/info
// (security.audit_sync). After sqliteWALSyncFailClosedAfter failures in a row
// the server fails closed to strict, the direction ADR-112 Amendment 8 sets
// for every doubt about standard: the tracker stops the audit flusher from
// using the NORMAL connection until restart, so every later read audit waits
// for its own fsync as at strict, and a disk that cannot sync fails those
// commits (and the reads behind them) loudly instead of silently widening the
// loss window.
//
// An fsync that has not returned by the deadline (three intervals) is a
// stall: it counts as one failure and one stall, logs one ERROR and fails
// closed to strict at once. The task starts no further fsync while it hangs
// (each call returns errSQLiteWALSyncStalled without a log line). If it
// returns later, see finishStalled.
//
// A tick that finds nothing pending or whose fsync succeeds within the
// deadline is reported to the tracker (TickCompleted): the commit path fails
// closed to strict while a pending NORMAL commit waits longer than
// store.SQLiteWALSyncTickStallIntervals intervals for a tick, and only an
// on-time tick lifts that again.
func (s *sqliteWALSyncer) syncIfPending() error {
	if s.inFlightSince.Load() != 0 {
		return errSQLiteWALSyncStalled
	}
	target, pending := s.tracker.Pending()
	if !pending {
		s.tracker.TickCompleted()
		return nil
	}
	started := time.Now()
	if !s.inFlightSince.CompareAndSwap(0, started.UnixNano()) {
		return errSQLiteWALSyncStalled
	}
	done := make(chan error, 1)
	go func() { done <- s.syncFile(s.walPath) }()
	timer := time.NewTimer(s.deadline())
	defer timer.Stop()
	select {
	case err := <-done:
		s.inFlightSince.Store(0)
		if err != nil {
			s.recordFailure(err)
			return err
		}
		s.recordSuccess(target)
		s.tracker.TickCompleted()
		return nil
	case <-timer.C:
		s.recordStall(started)
		go func() {
			s.finishStalled(target, started, <-done)
			s.inFlightSince.Store(0)
		}()
		return errSQLiteWALSyncStalled
	}
}

// recordSuccess marks every NORMAL commit up to target durable: target was
// read before the fsync began, so each of those commits had written its frames
// to the -wal file before it.
func (s *sqliteWALSyncer) recordSuccess(target uint64) {
	s.tracker.MarkSynced(target)
	s.syncs.Add(1)
	s.consecutive.Store(0)
	s.lastSyncAt.Store(time.Now().UnixNano())
	sqliteWALSyncsTotal.Inc()
}

func (s *sqliteWALSyncer) recordFailure(err error) {
	n := s.countFailure()
	log.Printf("ERROR: storage: audit_sync_interval: fsync of the SQLite -wal file failed (%d in a row): %v; "+
		"read-audit rows committed since the last sync are not yet durable", n, err)
	if n >= sqliteWALSyncFailClosedAfter && !s.tracker.FailedClosedUntilRestart() {
		s.tracker.FailClosedToStrict()
		log.Printf("ERROR: storage: audit_sync_interval: %d fsync failures in a row: audit durability fails closed "+
			"to strict until restart (every audit commit now waits for its own disk sync; ADR-112 Amendment 8)", n)
	}
}

// recordStall counts a stalled fsync as one failure and one stall, writes the
// one ERROR line for it and fails closed to strict.
func (s *sqliteWALSyncer) recordStall(started time.Time) {
	s.countFailure()
	s.stalls.Add(1)
	sqliteWALSyncStallsTotal.Inc()
	s.tracker.FailClosedToStrict()
	log.Printf("ERROR: storage: audit_sync_interval: fsync of the SQLite -wal file has not returned after %s "+
		"(deadline: %d intervals of %s); read-audit rows committed since the last sync are not yet durable; "+
		"audit durability fails closed to strict until restart (every audit commit now waits for its own disk sync; "+
		"ADR-112 Amendment 8); check the disk that holds the database",
		time.Since(started).Round(time.Millisecond), sqliteWALSyncDeadlineIntervals, s.interval)
}

// countFailure counts one failure and returns the failures in a row.
func (s *sqliteWALSyncer) countFailure() uint64 {
	s.failures.Add(1)
	s.lastFailureAt.Store(time.Now().UnixNano())
	sqliteWALSyncFailuresTotal.Inc()
	return s.consecutive.Add(1)
}

// finishStalled handles a stalled fsync that returned after its deadline. It
// runs on the stalled fsync's own goroutine, possibly after Close.
//
// A late success is a real fsync of the -wal file: every commit counted in
// target had written its frames before it began, so they are marked durable
// and the success is counted, exactly as on time. A late failure was already
// counted as the stall and is only logged. Either way audit stays at strict
// until restart (a disk that stalled once is not trusted with the NORMAL
// connection again), and the task may start its next fsync at the next tick.
func (s *sqliteWALSyncer) finishStalled(target uint64, started time.Time, err error) {
	took := time.Since(started).Round(time.Millisecond)
	if err != nil {
		log.Printf("ERROR: storage: audit_sync_interval: the stalled fsync of the SQLite -wal file failed after %s: %v; "+
			"audit durability stays strict until restart", took, err)
		return
	}
	s.recordSuccess(target)
	log.Printf("WARN: storage: audit_sync_interval: the stalled fsync of the SQLite -wal file returned after %s; "+
		"the read-audit rows it covered are durable; audit durability stays strict until restart", took)
}

// status is the task's reading for GET /system/info. It reads atomics only,
// so it answers while an fsync hangs. FailedClosedToStrict is the until-restart
// fail-closed only: a tick stall lifts on its own and is not part of that
// field's contract (auditsync.Status), and a status read never runs the
// tick-stall check.
func (s *sqliteWALSyncer) status() auditsync.Status {
	_, pending := s.tracker.Pending()
	st := auditsync.Status{
		IntervalMS:           s.interval.Milliseconds(),
		Pending:              pending,
		SyncsTotal:           s.syncs.Load(),
		FailuresTotal:        s.failures.Load(),
		StallsTotal:          s.stalls.Load(),
		ConsecutiveFailures:  s.consecutive.Load(),
		FailedClosedToStrict: s.tracker.FailedClosedUntilRestart(),
		LastSyncAt:           unixNanoTime(s.lastSyncAt.Load()),
		LastFailureAt:        unixNanoTime(s.lastFailureAt.Load()),
	}
	if since := unixNanoTime(s.inFlightSince.Load()); since != nil && time.Since(*since) > s.deadline() {
		st.StalledSince = since
	}
	return st
}

// unixNanoTime returns the UTC time of n UnixNano, nil for 0.
func unixNanoTime(n int64) *time.Time {
	if n == 0 {
		return nil
	}
	t := time.Unix(0, n).UTC()
	return &t
}

// sqliteWALPath returns the -wal file SQLite writes for db's main database:
// the database file name SQLite itself resolved (PRAGMA database_list, after
// any symlink or URI handling) plus "-wal", the name SQLite gives it. It
// refuses unless the database is in WAL mode and the file exists, so the task
// can never fsync a file SQLite is not writing.
func sqliteWALPath(db *gorm.DB) (string, error) {
	var mode string
	if err := db.Raw("PRAGMA journal_mode").Scan(&mode).Error; err != nil {
		return "", fmt.Errorf("reading PRAGMA journal_mode: %w", err)
	}
	if mode != "wal" {
		return "", fmt.Errorf("journal_mode is %q, want wal", mode)
	}
	var rows []struct {
		Name string
		File string
	}
	if err := db.Raw("PRAGMA database_list").Scan(&rows).Error; err != nil {
		return "", fmt.Errorf("reading PRAGMA database_list: %w", err)
	}
	for _, r := range rows {
		if r.Name != "main" {
			continue
		}
		if r.File == "" {
			return "", fmt.Errorf("the main database has no file")
		}
		wal := r.File + "-wal"
		if _, err := os.Stat(wal); err != nil {
			return "", fmt.Errorf("the -wal file: %w", err)
		}
		return wal, nil
	}
	return "", fmt.Errorf("PRAGMA database_list has no main database")
}

// startSQLiteWALSync starts the task for ls, whose read-audit connection is
// readDB, and registers its stop with ls (LocalStorage.Close) and its status
// with auditsync (GET /system/info). Any error refuses to start: standard on
// SQLite is never in effect without its bound.
func startSQLiteWALSync(ls *store.LocalStorage, readDB *gorm.DB, interval time.Duration) error {
	if interval <= 0 {
		return fmt.Errorf("audit_sync_interval: no interval (%s) for SQLite audit_durability standard", interval)
	}
	tracker := ls.SQLiteWALSyncTracker()
	if tracker == nil {
		return fmt.Errorf("SQLite read-audit connection has no sync tracker")
	}
	walPath, err := sqliteWALPath(readDB)
	if err != nil {
		return fmt.Errorf("audit_sync_interval: cannot locate the SQLite -wal file: %w", err)
	}
	s := newSQLiteWALSyncer(walPath, interval, tracker)
	tracker.ArmTickStall(interval)
	unregister := auditsync.Register(s.status)
	tracker.SetStop(func() error {
		defer unregister()
		return s.stop()
	})
	s.start()
	log.Printf("storage: audit_sync_interval %s: pending read-audit commits are made durable (fsync of the -wal file) at most every %s (ADR-112 Amendment 8)", interval, interval)
	return nil
}
