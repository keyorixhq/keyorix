package storage

// factory_sqlite_wal_sync_stall_test.go — an fsync of the -wal file that hangs
// instead of failing (ADR-112 Amendment 8, note of 2026-12-26). Before the
// deadline the task held its mutex across the fsync: it never counted a
// failure, never failed closed, and GET /system/info and Close waited for the
// disk. Now a stall fails closed to strict within three intervals, status
// answers throughout, and Close returns.

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/auditsync"
)

// lockedBuffer is a log destination safe for the task's goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) count(sub string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Count(b.buf.String(), sub)
}

// captureWALSyncLog sends the standard logger to a buffer until cleanup.
func captureWALSyncLog(t *testing.T) *lockedBuffer {
	t.Helper()
	b := &lockedBuffer{}
	prev := log.Writer()
	log.SetOutput(b)
	t.Cleanup(func() { log.SetOutput(prev) })
	return b
}

// hangWALSyncs makes the fsync of every task created after this call block
// until release is called (or the test ends), then return result.
func hangWALSyncs(t *testing.T, result error) (calls *atomic.Int64, release func()) {
	t.Helper()
	gate := make(chan struct{})
	var once sync.Once
	release = func() { once.Do(func() { close(gate) }) }
	calls = &atomic.Int64{}
	prev := sqliteWALSyncFile
	sqliteWALSyncFile = func(string) error {
		calls.Add(1)
		<-gate
		return result
	}
	t.Cleanup(func() { sqliteWALSyncFile = prev })
	return calls, release
}

const stallLogLine = "has not returned after"

// errSQLiteWALSyncStalledText is errSQLiteWALSyncStalled's text, spelled out
// so this file builds on the commit before the deadline (red proof).
const errSQLiteWALSyncStalledText = "an earlier fsync of the SQLite -wal file has not returned"

// statusJSON is st as GET /system/info serialises it (field names spelled
// out, for the same reason).
func statusJSON(t *testing.T, st *auditsync.Status) map[string]any {
	t.Helper()
	raw, err := json.Marshal(st)
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	return m
}

// statusWithinBound is how long a status read may take while the fsync hangs.
// The hung fsync blocks until the test releases it, so a status read that waits
// for the disk never answers at all: the bound only has to separate "answers"
// from "never answers", and a loaded hosted runner can delay a goroutine well
// past the 300 ms this used to be (CI-PARITY-1: no wall-clock assertions).
const statusWithinBound = 5 * time.Second

// statusWithin calls auditsync.Current and fails if it does not answer within
// d: it must never wait for the disk.
func statusWithin(t *testing.T, d time.Duration) *auditsync.Status {
	t.Helper()
	ch := make(chan *auditsync.Status, 1)
	go func() { ch <- auditsync.Current() }()
	select {
	case st := <-ch:
		require.NotNil(t, st)
		return st
	case <-time.After(d):
		t.Fatalf("auditsync.Current (GET /system/info) did not answer within %s while the fsync hangs", d)
		return nil
	}
}

// TestSQLiteWALSync_HungFsyncFailsClosedWithinTheDeadline is the report's
// TestR120_HungFsyncIsNotAFailure turned around. The fsync blocks; read audits
// keep coming for 60 intervals of 10ms. The task must count one stall, log one
// ERROR, fail closed to strict within three intervals of the fsync's start,
// start no second fsync behind the hung one, and keep answering status. Later
// read audits commit on the FULL pool. When the fsync finally returns, its
// success is counted, and audit stays strict.
func TestSQLiteWALSync_HungFsyncFailsClosedWithinTheDeadline(t *testing.T) {
	logs := captureWALSyncLog(t)
	calls, release := hangWALSyncs(t, nil)
	ls, _ := walCrashTestStorage(t, "standard", withSyncInterval("10ms"))
	t.Cleanup(release) // before the store's Close (cleanups run in reverse)
	tr := ls.SQLiteWALSyncTracker()
	seen := recordAuditBatchCommits(t)
	ctx := context.Background()

	require.NoError(t, ls.LogAuditEvent(ctx, readAuditEvent("secret.read", true, 0)))
	require.True(t, seen()[0].normal)
	require.Eventually(t, func() bool { return calls.Load() == 1 }, 5*time.Second, time.Millisecond)
	syncStarted := time.Now()
	require.Eventually(t, tr.FailedClosedUntilRestart, 5*time.Second, time.Millisecond,
		"a hung fsync must fail closed to strict")
	// Deadline 30ms; the generous bound only catches a task that waits for
	// the fsync (timeouts detect hangs, they do not enforce speed).
	require.Less(t, time.Since(syncStarted), 2*time.Second)

	start := time.Now()
	for i := 1; time.Since(start) < 600*time.Millisecond; i++ { // 60 intervals
		require.NoError(t, ls.LogAuditEvent(ctx, readAuditEvent("secret.read", true, i)))
		time.Sleep(5 * time.Millisecond)
	}
	for i, c := range seen()[1:] {
		require.False(t, c.normal, "read audit %d after the stall must commit on the FULL pool", i+1)
	}
	st := statusWithin(t, statusWithinBound)
	require.True(t, st.FailedClosedToStrict)
	require.EqualValues(t, 1, statusJSON(t, st)["stalls_total"], "one stall counted")
	require.EqualValues(t, 1, st.FailuresTotal)
	require.EqualValues(t, 1, st.ConsecutiveFailures)
	require.Zero(t, st.SyncsTotal)
	require.Contains(t, statusJSON(t, st), "stalled_since")
	require.NotNil(t, st.LastFailureAt)
	require.EqualValues(t, 1, calls.Load(), "no second fsync may start behind a hung one")
	require.Equal(t, 1, logs.count(stallLogLine), "one ERROR line per stall, not one per tick")
	require.Equal(t, 1, logs.count("ERROR: storage: audit_sync_interval"))

	release()
	// Wait for the stalled goroutine to finish, not only to count: it counts
	// the success and logs before it clears stalled_since, so a status read
	// between the two shows both (seen in about 1 run in 5 under -race).
	require.Eventually(t, func() bool {
		st := auditsync.Current()
		return st.SyncsTotal == 1 && st.StalledSince == nil
	}, 5*time.Second, time.Millisecond, "the late success is counted and the stall cleared")
	st = statusWithin(t, statusWithinBound)
	require.NotContains(t, statusJSON(t, st), "stalled_since")
	require.Zero(t, st.ConsecutiveFailures)
	require.True(t, st.FailedClosedToStrict, "a disk that stalled once keeps audit strict until restart")
	require.Equal(t, 1, logs.count("the stalled fsync of the SQLite -wal file returned after"))
	require.NoError(t, ls.LogAuditEvent(ctx, readAuditEvent("secret.read", true, 999)))
	got := seen()
	require.False(t, got[len(got)-1].normal)
	_, pending := tr.Pending()
	require.False(t, pending)
}

// TestSQLiteWALSync_CloseDoesNotWaitForAHungFsync: Close returns within the
// task's bound while the fsync hangs, whether the hung fsync is a tick's or
// Close's own final sync, and says the rows may not be durable.
func TestSQLiteWALSync_CloseDoesNotWaitForAHungFsync(t *testing.T) {
	captureWALSyncLog(t)
	_, release := hangWALSyncs(t, nil)
	ls, _ := walCrashTestStorage(t, "standard", withSyncInterval("10ms"))
	t.Cleanup(release) // after this test's own Close, before the cleanup Close
	require.NoError(t, ls.LogAuditEvent(context.Background(), readAuditEvent("secret.read", true, 1)))

	done := make(chan error, 1)
	go func() { done <- ls.Close() }()
	select {
	case err := <-done:
		require.ErrorContains(t, err, errSQLiteWALSyncStalledText)
		require.ErrorContains(t, err, "may not be durable")
	case <-time.After(5 * time.Second):
		t.Fatal("Close waited for the hung fsync")
	}
	require.Nil(t, auditsync.Current(), "a closed store's task no longer reports a status")
}
