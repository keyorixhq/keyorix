package license

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	storelib "github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/pgdsn"
	"github.com/keyorixhq/keyorix/pkg/licenseverify"
)

// clockMarkReplicaDBs opens n independent connection pools (one per replica) on one
// database: a WAL SQLite file with the production pragmas, or an isolated PostgreSQL
// database when KEYORIX_TEST_PG_DSN is set.
func clockMarkReplicaDBs(t *testing.T, backend string, n int) []*gorm.DB {
	t.Helper()
	var open func() (*gorm.DB, error)
	switch backend {
	case "sqlite":
		path := filepath.Join(t.TempDir(), "clockmark.db")
		open = func() (*gorm.DB, error) {
			return gorm.Open(sqlite.Open("file:"+path+"?_foreign_keys=1&_busy_timeout=10000&_journal_mode=WAL&_txlock=immediate&_synchronous=FULL"),
				&gorm.Config{Logger: logger.Discard})
		}
	case "postgres":
		dsn := os.Getenv("KEYORIX_TEST_PG_DSN")
		if dsn == "" {
			t.Skip("KEYORIX_TEST_PG_DSN not set — PostgreSQL-only test")
		}
		iso := pgdsn.IsolatedDatabase(t, dsn, "license_clockmark")
		open = func() (*gorm.DB, error) { return gorm.Open(postgres.Open(iso), &gorm.Config{Logger: logger.Discard}) }
	}
	dbs := make([]*gorm.DB, n)
	for i := range dbs {
		db, err := open()
		if err != nil {
			t.Fatalf("open replica %d: %v", i, err)
		}
		t.Cleanup(func() {
			if sqlDB, e := db.DB(); e == nil {
				_ = sqlDB.Close()
			}
		})
		dbs[i] = db
	}
	if err := dbs[0].AutoMigrate(&models.SystemMetadata{}); err != nil {
		t.Fatal(err)
	}
	return dbs
}

// TestClockMark_RealStorageTwoReplicas runs the keeper over the real system_metadata table
// with two replicas on independent connections, clocks 23 hours apart, observing
// concurrently every simulated hour for two days: the stored mark only rises, ends at the
// replica ahead's clock, and neither replica's licence degrades. Then a restart with the
// clock set back two days degrades (the mark survived in the database).
func TestClockMark_RealStorageTwoReplicas(t *testing.T) {
	setupLicence(t)
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			dbs := clockMarkReplicaDBs(t, backend, 2)
			ctx := context.Background()
			ha := &fakeHost{wall: t0.Add(23 * time.Hour)}
			hb := &fakeHost{wall: t0}
			ka := ha.keeper(storelib.NewLocalStorage(dbs[0]))
			kb := hb.keeper(storelib.NewLocalStorage(dbs[1]))
			reader := storelib.NewLocalStorage(dbs[1])
			// The first mark is already recorded (a first start waits ClockMarkStartConfirm, F2).
			if ok, err := reader.CompareAndSetSystemMetadata(ctx, ClockMarkKey, "", false, ha.wall.Format(time.RFC3339Nano)); err != nil || !ok {
				t.Fatalf("seed mark: ok=%v err=%v", ok, err)
			}
			storedMark := func() time.Time {
				raw, found, err := reader.GetSystemMetadata(ctx, ClockMarkKey)
				if err != nil || !found {
					t.Fatalf("read mark: found=%v err=%v", found, err)
				}
				v, err := time.Parse(time.RFC3339Nano, raw)
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
			var last time.Time
			for hour := range 48 {
				var wg sync.WaitGroup
				errs := make([]error, 2)
				for i, k := range []*ClockMark{ka, kb} {
					wg.Go(func() { errs[i] = k.Observe(ctx) })
				}
				wg.Wait()
				for i, err := range errs {
					if err != nil {
						t.Fatalf("hour %d replica %d: %v", hour, i, err)
					}
				}
				for i, r := range []struct {
					h *fakeHost
					k *ClockMark
				}{{ha, ka}, {hb, kb}} {
					if got := status(r.h, r.k); got != licenseverify.StateActive {
						t.Fatalf("hour %d replica %d degraded: %s", hour, i, got)
					}
				}
				s := storedMark()
				if s.Before(last) {
					t.Fatalf("hour %d: stored mark went back from %s to %s", hour, last, s)
				}
				last = s
				ha.advance(observeEvery)
				hb.advance(observeEvery)
			}
			if want := ha.wall.Add(-observeEvery); !last.Equal(want) {
				t.Fatalf("final mark %s, want the replica ahead's last record %s", last, want)
			}

			hc := &fakeHost{wall: last.Add(-48 * time.Hour)}
			kc := hc.keeper(storelib.NewLocalStorage(dbs[0]))
			observe(t, kc)
			if got := rollback(t, hc, kc); got != licenseverify.StateExpired {
				t.Fatalf("restart with the clock set back two days: a licence expiring at the held clock is %s, want expired", got)
			}
			if !storedMark().Equal(last) {
				t.Fatalf("a set-back restart must not lower the mark: %s", storedMark())
			}
		})
	}
}
