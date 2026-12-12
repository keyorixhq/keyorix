// local_audit_mutation_tx_bench_postgres_test.go — PERF-AUDIT-LOCK-1: what a
// secret mutation's in-transaction audit append (logAuditEventDirect on a
// WithTransaction clone, AUDIT-MUTATION-TX-1) costs the cluster. KEYAUDIT is
// held from the lock statement to COMMIT, so audited writes are serialised and
// capped at 1 / (that hold time). pg-gated (KEYORIX_TEST_PG_DSN).
//
//	go test -run '^$' -bench BenchmarkAuditMutationTx_Postgres -benchtime 4000x ./internal/storage/store
//
// KEYORIX_BENCH_COMMIT_SLEEP_MS (for example 0.8) adds that much time to every
// COMMIT, under the lock, through a deferred constraint trigger: a stand-in for
// a slow WAL fsync (network block storage) on a Postgres whose fsync is off.
package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testutil/pgdsn"
)

// lockHoldTracer measures, per connection, the time from the KEYAUDIT lock
// statement's answer to the COMMIT's answer: how long the transaction held
// the lock, as the client sees it. It also counts the statements in between.
type lockHoldTracer struct {
	mu     sync.Mutex
	start  map[*pgx.Conn]time.Time
	stmts  map[*pgx.Conn]int
	holds  []time.Duration
	inLock []int
}

type lockHoldSQLKey struct{}

func newLockHoldTracer() *lockHoldTracer {
	return &lockHoldTracer{start: map[*pgx.Conn]time.Time{}, stmts: map[*pgx.Conn]int{}}
}

func (l *lockHoldTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, lockHoldSQLKey{}, data.SQL)
}

func (l *lockHoldTracer) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryEndData) {
	sql, _ := ctx.Value(lockHoldSQLKey{}).(string)
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case strings.Contains(sql, "pg_advisory_xact_lock") && data.Err == nil:
		l.start[conn] = now
		l.stmts[conn] = 0
	case strings.EqualFold(sql, "commit"):
		if t, ok := l.start[conn]; ok && data.Err == nil {
			l.holds = append(l.holds, now.Sub(t))
			l.inLock = append(l.inLock, l.stmts[conn])
		}
		delete(l.start, conn)
	case strings.EqualFold(sql, "rollback"):
		delete(l.start, conn)
	default:
		if _, ok := l.start[conn]; ok {
			l.stmts[conn]++
		}
	}
}

func (l *lockHoldTracer) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.holds, l.inLock = nil, nil
}

// summary returns the mean, p50 and p99 hold and the mean statements run
// between the lock and COMMIT.
func (l *lockHoldTracer) summary() (mean, p50, p99 time.Duration, stmts float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.holds) == 0 {
		return 0, 0, 0, 0
	}
	h := slices.Clone(l.holds)
	slices.Sort(h)
	var sum time.Duration
	for _, d := range h {
		sum += d
	}
	n := 0
	for _, s := range l.inLock {
		n += s
	}
	return sum / time.Duration(len(h)), h[len(h)/2], h[len(h)*99/100], float64(n) / float64(len(l.inLock))
}

// mutationTxBenchStore is a LocalStorage on its own schema and a pgx pool of
// conns connections traced by tracer, with the audit tables and two stand-ins
// for secret_versions and secret_nodes.
func mutationTxBenchStore(b *testing.B, conns int, tracer *lockHoldTracer) *LocalStorage {
	b.Helper()
	dsn := os.Getenv("KEYORIX_TEST_PG_DSN")
	if dsn == "" {
		b.Skip("KEYORIX_TEST_PG_DSN not set — PostgreSQL-only benchmark")
	}
	var suffix [6]byte
	_, err := rand.Read(suffix[:])
	require.NoError(b, err)
	schema := "audit_mtx_" + hex.EncodeToString(suffix[:])
	admin, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Discard})
	require.NoError(b, err)
	require.NoError(b, admin.Exec("CREATE SCHEMA "+schema).Error)
	b.Cleanup(func() {
		_ = admin.Exec("DROP SCHEMA IF EXISTS " + schema + " CASCADE").Error
		if a, e := admin.DB(); e == nil {
			_ = a.Close()
		}
	})
	cc, err := pgx.ParseConfig(pgdsn.PGSearchPathDSN(dsn, schema))
	require.NoError(b, err)
	cc.Tracer = tracer
	sqlDB := stdlib.OpenDB(*cc)
	sqlDB.SetMaxOpenConns(conns)
	sqlDB.SetMaxIdleConns(conns)
	b.Cleanup(func() { _ = sqlDB.Close() })
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{Logger: logger.Discard})
	require.NoError(b, err)
	require.NoError(b, db.AutoMigrate(&models.AuditEvent{}, &models.SecretAccessLog{}))
	for _, q := range []string{
		"CREATE TABLE bench_nodes (id bigint PRIMARY KEY, version int NOT NULL, updated_at timestamptz)",
		"INSERT INTO bench_nodes SELECT g, 0, now() FROM generate_series(1, 64) g",
		"CREATE TABLE bench_versions (id bigserial PRIMARY KEY, node_id bigint NOT NULL, version int NOT NULL, payload bytea, created_at timestamptz DEFAULT now())",
	} {
		require.NoError(b, db.Exec(q).Error)
	}
	if ms := os.Getenv("KEYORIX_BENCH_COMMIT_SLEEP_MS"); ms != "" {
		v, err := strconv.ParseFloat(ms, 64)
		require.NoError(b, err)
		require.NoError(b, db.Exec(fmt.Sprintf(`CREATE FUNCTION bench_slow_commit() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN PERFORM pg_sleep(%g); RETURN NULL; END$$`, v/1000)).Error)
		require.NoError(b, db.Exec(`CREATE CONSTRAINT TRIGGER bench_slow_commit AFTER INSERT ON bench_versions DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION bench_slow_commit()`).Error)
	}
	return NewLocalStorage(db)
}

// BenchmarkAuditMutationTx_Postgres runs secret-mutation-shaped transactions
// (a version INSERT, a node UPDATE, then the audit row and its access-log row
// through the transaction's store, last) from 1, 4, 16 and 50 writers, and
// reports writes/s and the KEYAUDIT hold per transaction. The chain must
// verify afterwards.
func BenchmarkAuditMutationTx_Postgres(b *testing.B) {
	for _, writers := range []int{1, 4, 16, 50} {
		b.Run(fmt.Sprintf("writers=%d", writers), func(b *testing.B) {
			tracer := newLockHoldTracer()
			ls := mutationTxBenchStore(b, writers+2, tracer)
			ctx := context.Background()
			payload := make([]byte, 256)
			success := true
			var next atomic.Int64
			var failed atomic.Int64
			mutate := func(w int) {
				for {
					i := next.Add(1)
					if i > int64(b.N) {
						return
					}
					node := uint(w%64 + 1)
					project := uint(1)
					err := ls.WithTransaction(ctx, func(s storage.Storage) error {
						tx := s.(*LocalStorage)
						if err := tx.db.Exec("INSERT INTO bench_versions (node_id, version, payload) VALUES (?, ?, ?)", node, i, payload).Error; err != nil {
							return err
						}
						if err := tx.db.Exec("UPDATE bench_nodes SET version = version + 1, updated_at = now() WHERE id = ?", node).Error; err != nil {
							return err
						}
						now := time.Now()
						return tx.LogAuditEventWithAccessLog(ctx, &models.AuditEvent{
							EventType: "secret.updated", SecretNodeID: &node, ProjectID: &project, IPAddress: "10.0.0.1",
							Description: fmt.Sprintf("User bench updated secret s-%d", node), Success: &success,
							EventTime: now, Diff: `{"value":{"changed":true}}`,
						}, &models.SecretAccessLog{SecretNodeID: node, AccessedBy: "bench", AccessTime: now, Action: "update", IPAddress: "10.0.0.1"})
					})
					if err != nil {
						failed.Add(1)
						b.Error(err)
						return
					}
				}
			}
			// Warm every connection's statement cache before timing.
			warm := min(b.N, writers*4)
			var wg sync.WaitGroup
			next.Store(int64(b.N - warm))
			for w := range writers {
				wg.Go(func() { mutate(w) })
			}
			wg.Wait()
			tracer.reset()
			next.Store(0)

			b.ResetTimer()
			start := time.Now()
			for w := range writers {
				wg.Go(func() { mutate(w) })
			}
			wg.Wait()
			elapsed := time.Since(start)
			b.StopTimer()

			require.Zero(b, failed.Load())
			mean, p50, p99, stmts := tracer.summary()
			b.ReportMetric(float64(b.N)/elapsed.Seconds(), "writes/s")
			b.ReportMetric(float64(mean.Microseconds()), "hold-mean-us")
			b.ReportMetric(float64(p50.Microseconds()), "hold-p50-us")
			b.ReportMetric(float64(p99.Microseconds()), "hold-p99-us")
			b.ReportMetric(stmts, "stmts-in-lock")
			v, err := ls.VerifyAuditChain(ctx, nil)
			require.NoError(b, err)
			require.True(b, v.Valid, "chain must verify after the run: %+v", v)
		})
	}
}
