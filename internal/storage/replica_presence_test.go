package storage

// replica_presence_test.go — ADR-142 section 8 rules 3 and 4 against real
// databases: never overloaded as the only replica, at most fewer than half of
// the live replicas overloaded (independent connections, as separate server
// processes have), and a cap store that fails or stalls keeps the replica
// ready. PostgreSQL cases need KEYORIX_TEST_PG_DSN.

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/admission"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

// presenceClock is the readiness clock; the cap itself uses the database's now().
type presenceClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *presenceClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *presenceClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// saturated reports a full limiter, so only the entry rule decides.
func saturated() (int, int) { return 1, 1 }

// capOf keeps a nil *ReplicaPresence out of the interface, as the server wiring does.
func capOf(p *ReplicaPresence) admission.ClusterCap {
	if p == nil {
		return nil
	}
	return p
}

// flood spends `seconds` readiness-clock seconds in which every decision is a
// refusal, evaluating the rules after each.
func flood(r *admission.Readiness, clk *presenceClock, seconds int) {
	for range seconds {
		for range 3 {
			r.Record(true)
		}
		clk.Add(time.Second)
		r.Tick(context.Background())
	}
}

func migratedSQLite(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "presence.db")), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	t.Cleanup(func() {
		if sqlDB, e := db.DB(); e == nil {
			_ = sqlDB.Close()
		}
	})
	require.NoError(t, (&DefaultStorageFactory{}).migrateDatabase(db))
	return db
}

func migratedPostgres(t *testing.T) string {
	t.Helper()
	dsn := pgIsolatedDatabaseDSN(t, pgTestDSN(t))
	require.NoError(t, (&DefaultStorageFactory{}).migrateDatabase(pgRawOpen(t, dsn)))
	return dsn
}

func TestCapAllows_FewerThanHalf(t *testing.T) {
	for _, c := range []struct {
		liveOthers, overOthers int
		want                   bool
	}{
		{0, 0, false}, // alone
		{1, 0, false}, // 1 of 2 is half, not fewer
		{2, 0, true},  // 1 of 3
		{2, 1, false}, // 2 of 3
		{3, 0, true},  // 1 of 4
		{3, 1, false}, // 2 of 4
		{4, 1, true},  // 2 of 5
		{4, 2, false}, // 3 of 5
	} {
		require.Equal(t, c.want, capAllows(c.liveOthers, c.overOthers), "%d live others, %d overloaded", c.liveOthers, c.overOthers)
	}
}

// TestReadiness_NeverOverloadedAlone is rule 3: sustained refusals on the only
// replica never make it report overloaded (the ADR's "never the only replica").
func TestReadiness_NeverOverloadedAlone(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) {
		db := migratedSQLite(t)
		require.True(t, tableExists(db, "replica_presence"), "the table exists on SQLite too")
		p := NewReplicaPresence(db, "solo")
		require.Nil(t, p, "SQLite has no cluster cap: single node by design")
		clk := &presenceClock{t: time.Unix(1_800_000_000, 0)}
		r := admission.NewReadiness(clk.Now, saturated, capOf(p))
		flood(r, clk, 3*admission.EntryWindow)
		require.False(t, r.Overloaded(), "a SQLite server reported overloaded")
	})

	t.Run("postgres, one replica", func(t *testing.T) {
		dsn := migratedPostgres(t)
		db := pgRawOpen(t, dsn)
		ctx := context.Background()
		// A replica gone for a minute is not live and does not count.
		require.NoError(t, db.Exec("INSERT INTO replica_presence (replica_id, last_seen, overloaded) VALUES ('gone', now() - interval '1 minute', false)").Error)

		p := NewReplicaPresence(db, "solo")
		require.NotNil(t, p)
		clk := &presenceClock{t: time.Unix(1_800_000_000, 0)}
		r := admission.NewReadiness(clk.Now, saturated, p)
		require.NoError(t, r.Beat(ctx))
		flood(r, clk, 3*admission.EntryWindow)
		require.False(t, r.Overloaded(), "the only live replica reported overloaded")

		var overloaded bool
		require.NoError(t, db.Raw("SELECT overloaded FROM replica_presence WHERE replica_id = 'solo'").Scan(&overloaded).Error)
		require.False(t, overloaded, "the refused switch must not mark the row")
	})
}

// replica is one simulated server process: its own connection pool, presence
// row and readiness.
type replica struct {
	db  *gorm.DB
	p   *ReplicaPresence
	r   *admission.Readiness
	clk *presenceClock
}

func newReplicas(t *testing.T, dsn string, n int) []*replica {
	t.Helper()
	out := make([]*replica, n)
	for i := range out {
		db := pgRawOpen(t, dsn) // independent pool per replica
		p := NewReplicaPresence(db, "replica-"+string(rune('a'+i)))
		clk := &presenceClock{t: time.Unix(1_800_000_000, 0)}
		out[i] = &replica{db: db, p: p, r: admission.NewReadiness(clk.Now, saturated, p), clk: clk}
		require.NoError(t, out[i].r.Beat(context.Background()))
	}
	return out
}

// floodAll floods every replica at once: each second all replicas record
// refusals and tick concurrently, so their cap transactions race.
func floodAll(reps []*replica, seconds int) {
	for range seconds {
		var wg sync.WaitGroup
		for _, rp := range reps {
			wg.Go(func() {
				for range 3 {
					rp.r.Record(true)
				}
				rp.clk.Add(time.Second)
				rp.r.Tick(context.Background())
			})
		}
		wg.Wait()
	}
}

func countOverloaded(reps []*replica) int {
	n := 0
	for _, rp := range reps {
		if rp.r.Overloaded() {
			n++
		}
	}
	return n
}

// TestReadiness_ClusterCapKeepsHalfReady is rule 4 on PostgreSQL with
// independent connections: every replica is flooded, and the cap lets fewer
// than half of the live replicas report overloaded.
func TestReadiness_ClusterCapKeepsHalfReady(t *testing.T) {
	t.Run("three replicas: exactly one overloaded", func(t *testing.T) {
		dsn := migratedPostgres(t)
		reps := newReplicas(t, dsn, 3)
		floodAll(reps, 3*admission.EntryWindow)
		require.Equal(t, 1, countOverloaded(reps), "with 3 live replicas exactly one may report overloaded")

		var marked int64
		require.NoError(t, reps[0].db.Raw("SELECT count(*) FROM replica_presence WHERE overloaded").Scan(&marked).Error)
		require.EqualValues(t, 1, marked, "the rows agree with the replicas")
	})

	t.Run("five replicas: two overloaded, three ready", func(t *testing.T) {
		dsn := migratedPostgres(t)
		reps := newReplicas(t, dsn, 5)
		floodAll(reps, 3*admission.EntryWindow)
		require.Equal(t, 2, countOverloaded(reps))
	})

	t.Run("a stale overloaded row does not count", func(t *testing.T) {
		dsn := migratedPostgres(t)
		reps := newReplicas(t, dsn, 3)
		// A crashed replica left its row overloaded a minute ago.
		require.NoError(t, reps[0].db.Exec("INSERT INTO replica_presence (replica_id, last_seen, overloaded) VALUES ('crashed', now() - interval '1 minute', true)").Error)
		floodAll(reps, 3*admission.EntryWindow)
		require.Equal(t, 1, countOverloaded(reps))
	})

	t.Run("the overloaded replica left alone reports ready at its next beat", func(t *testing.T) {
		dsn := migratedPostgres(t)
		reps := newReplicas(t, dsn, 3)
		floodAll(reps, 3*admission.EntryWindow)
		require.Equal(t, 1, countOverloaded(reps))
		var over *replica
		for _, rp := range reps {
			if rp.r.Overloaded() {
				over = rp
			}
		}
		// The two ready replicas stop (their rows go stale).
		require.NoError(t, over.db.Exec("UPDATE replica_presence SET last_seen = now() - interval '1 minute' WHERE replica_id <> ?", over.p.ReplicaID()).Error)
		require.NoError(t, over.r.Beat(context.Background()))
		require.False(t, over.r.Overloaded(), "overloaded with no other live replica")
	})
}

// hangingCap answers only when its context ends.
type hangingCap struct{}

func (hangingCap) Beat(ctx context.Context, _ bool) (bool, error) {
	<-ctx.Done()
	return true, ctx.Err()
}
func (hangingCap) Leave(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
func (hangingCap) TryMarkOverloaded(ctx context.Context) (bool, error) {
	<-ctx.Done()
	return true, ctx.Err()
}

// TestReadiness_CapUnreachableStaysReady: a cap store that errors, stalls or
// cannot be reached keeps the replica ready (fails open), and an overloaded
// replica that loses its store reports ready again. Asserted on the effect
// (Overloaded and the elapsed time), not on a returned error.
func TestReadiness_CapUnreachableStaysReady(t *testing.T) {
	t.Run("a cap that never answers", func(t *testing.T) {
		clk := &presenceClock{t: time.Unix(1_800_000_000, 0)}
		r := admission.NewReadiness(clk.Now, saturated, hangingCap{})
		flood(r, clk, admission.EntryWindow-1)
		r.Record(true)
		clk.Add(time.Second)
		start := time.Now()
		r.Tick(context.Background())
		elapsed := time.Since(start)
		require.False(t, r.Overloaded())
		require.GreaterOrEqual(t, elapsed, admission.CapDecisionTimeout)
		require.Less(t, elapsed, admission.CapDecisionTimeout+2*time.Second)
	})

	t.Run("unreachable PostgreSQL server", func(t *testing.T) {
		// A Unix socket directory that does not exist: no server answers.
		db, err := gorm.Open(postgres.New(postgres.Config{DSN: "host=" + filepath.Join(t.TempDir(), "no-server") + " dbname=keyorix sslmode=disable connect_timeout=1"}),
			&gorm.Config{Logger: logger.Discard, DisableAutomaticPing: true})
		require.NoError(t, err)
		t.Cleanup(func() {
			if sqlDB, e := db.DB(); e == nil {
				_ = sqlDB.Close()
			}
		})
		p := NewReplicaPresence(db, "cut-off")
		require.NotNil(t, p)
		clk := &presenceClock{t: time.Unix(1_800_000_000, 0)}
		r := admission.NewReadiness(clk.Now, saturated, p)
		require.Error(t, r.Beat(context.Background()))
		flood(r, clk, 3*admission.EntryWindow)
		require.False(t, r.Overloaded())
	})

	t.Run("stalled PostgreSQL: the decision gives up after the timeout", func(t *testing.T) {
		dsn := migratedPostgres(t)
		reps := newReplicas(t, dsn, 3)
		// Another session holds the table: the cap transaction cannot take its lock.
		blocker := pgRawOpen(t, dsn)
		tx := blocker.Begin()
		require.NoError(t, tx.Error)
		t.Cleanup(func() { tx.Rollback() })
		require.NoError(t, tx.Exec("LOCK TABLE replica_presence IN ACCESS EXCLUSIVE MODE").Error)

		r, clk := reps[0].r, reps[0].clk
		for range admission.EntryWindow - 1 {
			r.Record(true)
			clk.Add(time.Second)
			r.Tick(context.Background())
		}
		r.Record(true)
		clk.Add(time.Second)
		start := time.Now()
		r.Tick(context.Background()) // the entry rule holds: the cap is asked and stalls
		elapsed := time.Since(start)
		require.False(t, r.Overloaded(), "overloaded although the cap could not decide")
		require.Less(t, elapsed, admission.CapDecisionTimeout+2*time.Second, "the decision must be bounded")
		require.GreaterOrEqual(t, elapsed, admission.CapDecisionTimeout, "the cap was not actually asked")
	})

	t.Run("overloaded replica whose store goes away reports ready", func(t *testing.T) {
		dsn := migratedPostgres(t)
		reps := newReplicas(t, dsn, 3)
		floodAll(reps, 3*admission.EntryWindow)
		var over *replica
		for _, rp := range reps {
			if rp.r.Overloaded() {
				over = rp
			}
		}
		require.NotNil(t, over)
		sqlDB, err := over.db.DB()
		require.NoError(t, err)
		require.NoError(t, sqlDB.Close())
		require.Error(t, over.r.Beat(context.Background()))
		require.False(t, over.r.Overloaded())
	})
}
