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
// failure it fails closed to strict (see syncIfPending).
package storage

import (
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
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

var (
	sqliteWALSyncsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "keyorix_audit_wal_syncs_total",
		Help: "Successful fsyncs of the SQLite -wal file by the audit_sync_interval task (audit_durability standard on SQLite only).",
	})
	sqliteWALSyncFailuresTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "keyorix_audit_wal_sync_failures_total",
		Help: "Failed fsyncs of the SQLite -wal file by the audit_sync_interval task; three in a row move audit to strict until restart.",
	})
)

// sqliteWALSyncer is the task. All of its state is guarded by mu, held only
// by the task itself and by status readers: never by a commit.
type sqliteWALSyncer struct {
	walPath  string
	interval time.Duration
	tracker  *store.SQLiteWALSyncTracker
	// syncFile fsyncs the file at path (sqliteWALSyncFile when created).
	syncFile func(path string) error

	mu            sync.Mutex
	syncs         uint64
	failures      uint64
	consecutive   uint64
	lastSyncAt    time.Time
	lastFailureAt time.Time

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
func (s *sqliteWALSyncer) stop() error {
	s.stopOnce.Do(func() {
		close(s.cancel)
		<-s.done
		s.stopErr = s.syncIfPending()
	})
	return s.stopErr
}

// syncIfPending fsyncs the -wal file when the tracker reports a NORMAL commit
// not yet known to be durable, and does nothing otherwise.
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
func (s *sqliteWALSyncer) syncIfPending() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	target, pending := s.tracker.Pending()
	if !pending {
		return nil
	}
	if err := s.syncFile(s.walPath); err != nil {
		s.failures++
		s.consecutive++
		s.lastFailureAt = time.Now().UTC()
		sqliteWALSyncFailuresTotal.Inc()
		log.Printf("ERROR: storage: audit_sync_interval: fsync of the SQLite -wal file failed (%d in a row): %v; "+
			"read-audit rows committed since the last sync are not yet durable", s.consecutive, err)
		if s.consecutive >= sqliteWALSyncFailClosedAfter && !s.tracker.FailedClosed() {
			s.tracker.FailClosedToStrict()
			log.Printf("ERROR: storage: audit_sync_interval: %d fsync failures in a row: audit durability fails closed "+
				"to strict until restart (every audit commit now waits for its own disk sync; ADR-112 Amendment 8)",
				s.consecutive)
		}
		return err
	}
	s.tracker.MarkSynced(target)
	s.syncs++
	s.consecutive = 0
	s.lastSyncAt = time.Now().UTC()
	sqliteWALSyncsTotal.Inc()
	return nil
}

// status is the task's reading for GET /system/info.
func (s *sqliteWALSyncer) status() auditsync.Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, pending := s.tracker.Pending()
	st := auditsync.Status{
		IntervalMS:           s.interval.Milliseconds(),
		Pending:              pending,
		SyncsTotal:           s.syncs,
		FailuresTotal:        s.failures,
		ConsecutiveFailures:  s.consecutive,
		FailedClosedToStrict: s.tracker.FailedClosed(),
	}
	if !s.lastSyncAt.IsZero() {
		t := s.lastSyncAt
		st.LastSyncAt = &t
	}
	if !s.lastFailureAt.IsZero() {
		t := s.lastFailureAt
		st.LastFailureAt = &t
	}
	return st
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
	unregister := auditsync.Register(s.status)
	tracker.SetStop(func() error {
		defer unregister()
		return s.stop()
	})
	s.start()
	log.Printf("storage: audit_sync_interval %s: pending read-audit commits are made durable (fsync of the -wal file) at most every %s (ADR-112 Amendment 8)", interval, interval)
	return nil
}
