package storage

// factory_sqlite_wal_sync_load_test.go — the loss bound of SQLite
// audit_durability standard under sustained load (ADR-112 Amendment 8,
// Decision 1; report FABLE-INFOSEC-R120-1, F4). The idle-shape tests write a
// few rows and wait; this one writes a read audit every 10ms across many
// intervals and cuts power (simulated, as in
// factory_sqlite_wal_sync_crash_test.go) every 50ms.

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// walSyncSpan is one task fsync: when it ran, and the -wal size just before
// it, every byte below which is durable once it returned without error.
type walSyncSpan struct {
	start, end time.Time
	sizeBefore int64
	err        error
}

// recordWALSyncSpans times every fsync of the task created after this call.
func recordWALSyncSpans(t *testing.T) func() []walSyncSpan {
	t.Helper()
	var mu sync.Mutex
	var recs []walSyncSpan
	prev := sqliteWALSyncFile
	sqliteWALSyncFile = func(path string) error {
		var size int64 = -1
		if fi, err := os.Stat(path); err == nil {
			size = fi.Size()
		}
		start := time.Now()
		err := fsyncFile(path)
		end := time.Now()
		mu.Lock()
		recs = append(recs, walSyncSpan{start: start, end: end, sizeBefore: size, err: err})
		mu.Unlock()
		return err
	}
	t.Cleanup(func() { sqliteWALSyncFile = prev })
	return func() []walSyncSpan {
		mu.Lock()
		defer mu.Unlock()
		return append([]walSyncSpan(nil), recs...)
	}
}

// sqliteWALLossSlack is what the bound allows beyond one interval: the fsync
// itself, the writer's 10ms pace and scheduling on a loaded host.
const sqliteWALLossSlack = 100 * time.Millisecond

// TestSQLiteWALSync_PowerCutUnderSustainedLoadLosesAtMostOneInterval: one FULL
// row, then a successful read audit every 10ms for 1.3s on a store the factory
// built at standard. For a power cut every 50ms the crash image is the
// database file plus the -wal file cut at the largest prefix an fsync had
// covered by then (the FULL commit's, or a task fsync that had returned). At
// every cut the FULL row survives, the recovered chain verifies, the survivors
// are exactly the oldest acknowledged read audits, and the oldest lost one is
// younger than audit_sync_interval + 100ms.
func TestSQLiteWALSync_PowerCutUnderSustainedLoadLosesAtMostOneInterval(t *testing.T) {
	for _, interval := range []time.Duration{100 * time.Millisecond, 500 * time.Millisecond} {
		t.Run(interval.String(), func(t *testing.T) {
			syncs := recordWALSyncSpans(t)
			ls, dbPath := walCrashTestStorage(t, "standard", withSyncInterval(interval.String()))
			ctx := context.Background()
			resetWAL(t, ls, dbPath)
			full := readAuditEvent("secret.updated", true, 0)
			require.NoError(t, ls.LogAuditEvent(ctx, full))
			fullDurable := walSize(t, dbPath)

			type ack struct {
				at   time.Time
				desc string
			}
			var acks []ack
			t0 := time.Now()
			last := fullDurable
			for i := 1; time.Since(t0) < 1300*time.Millisecond; i++ {
				ev := readAuditEvent("secret.read", true, i)
				require.NoError(t, ls.LogAuditEvent(ctx, ev))
				acks = append(acks, ack{at: time.Now(), desc: ev.Description})
				sz := walSize(t, dbPath)
				require.Greater(t, sz, last, "the -wal file must only grow (no checkpoint restart) for the prefix model")
				last = sz
				time.Sleep(10 * time.Millisecond)
			}
			end := time.Now()
			recs := syncs()
			require.False(t, ls.SQLiteWALSyncTracker().FailedClosed(),
				"the task failed closed during the run (an fsync over three intervals?); the cut model counts only task fsyncs")
			require.NotEmpty(t, recs, "the task must have synced during the run")

			bound := interval + sqliteWALLossSlack
			maxLost, maxAge := 0, time.Duration(0)
			var line []string
			for cut := t0.Add(50 * time.Millisecond); cut.Before(end); cut = cut.Add(50 * time.Millisecond) {
				durable := fullDurable
				for _, r := range recs {
					if r.err == nil && !r.end.After(cut) && r.sizeBefore > durable {
						durable = r.sizeBefore
					}
				}
				acked := 0
				for _, a := range acks {
					if !a.at.After(cut) {
						acked++
					}
				}
				survivors := recoverCrashImage(t, crashImage(t, dbPath, durable))
				require.NotEmpty(t, survivors)
				require.Equal(t, full.Description, survivors[0], "cut at %s: the FULL row must survive", cut.Sub(t0))
				kept := len(survivors) - 1
				for i, d := range survivors[1:] {
					require.Equal(t, acks[i].desc, d, "cut at %s: survivors must be the oldest read audits, in order", cut.Sub(t0))
				}
				lost := max(acked-kept, 0)
				if lost > 0 {
					age := cut.Sub(acks[kept].at)
					require.Less(t, age, bound,
						"cut at %s: the oldest lost read audit was acknowledged %s before the cut (interval %s)", cut.Sub(t0), age, interval)
					maxAge = max(maxAge, age)
				}
				maxLost = max(maxLost, lost)
				line = append(line, fmt.Sprintf("%d:%d", cut.Sub(t0).Milliseconds(), lost))
			}
			t.Logf("interval=%s acked=%d task_fsyncs=%d max_lost_rows=%d max_age_of_oldest_lost=%s bound=%s cuts(ms:lost)=%s",
				interval, len(acks), len(recs), maxLost, maxAge.Round(time.Millisecond), bound, strings.Join(line, " "))
		})
	}
}
