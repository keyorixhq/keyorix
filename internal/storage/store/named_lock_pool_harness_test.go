package store_test

import (
	"context"
	"testing"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	storagefactory "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// attachNamedLockPool gives a Postgres LocalStorage built directly by a harness
// the dedicated advisory-lock pool the storage factory wires in production
// (factory_postgres.go, NamedLockPoolSize; SetNamedLockDB). dsn must be the
// DSN of the request pool, so the lock sessions land in the same database and
// the same per-process search_path schema.
//
// Harnesses cap the request pool at ONE connection on purpose (no pooled-
// connection visibility noise in a sequential differential). Without a lock
// pool WithNamedLock then pins that one connection for its advisory-lock
// session and the callback's own query waits for a second one forever
// (NAMEDLOCK-POOL-1; RestoreSecret of an environment secret hits it). The lock
// pool is closed with the test, after the storage's own cleanups.
func attachNamedLockPool(tb testing.TB, ls *store.LocalStorage, dsn string) {
	tb.Helper()
	lockGorm, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		tb.Fatalf("open pg named-lock pool: %v", err)
	}
	lockSQL, err := lockGorm.DB()
	if err != nil {
		tb.Fatalf("pg named-lock pool handle: %v", err)
	}
	lockSQL.SetMaxOpenConns(storagefactory.NamedLockPoolSize)
	tb.Cleanup(func() { _ = lockSQL.Close() })
	ls.SetNamedLockDB(lockSQL)
}

// TestDifferentialHarness_PGRestoreEnvironmentSecret_DoesNotSelfDeadlock pins the
// harness property attachNamedLockPool provides: on the one-connection Postgres
// request pool, delete-then-restore of an environment secret (RestoreSecret runs
// under WithNamedLock and checks the environment inside it) completes. Without
// the lock pool the callback's query waits for the connection the lock session
// pins; the bounded context turns that hang into a fast failure.
func TestDifferentialHarness_PGRestoreEnvironmentSecret_DoesNotSelfDeadlock(t *testing.T) {
	w := newDiffWorld(t, "nlpool_")
	w.reset(t)
	bg := context.Background()
	for _, sd := range []*diffSide{w.s, w.p} {
		n, err := sd.ls.CreateSecret(bg, &models.SecretNode{Name: "alpha", ProjectID: sd.proj, EnvironmentID: sd.env, OwnerID: diffFixedOwnerID})
		if err != nil {
			t.Fatalf("%s CreateSecret: %v", sd.label, err)
		}
		ctx, cancel := context.WithTimeout(bg, 15*time.Second)
		if err := sd.ls.DeleteSecret(ctx, n.ID); err != nil {
			cancel()
			t.Fatalf("%s DeleteSecret: %v", sd.label, err)
		}
		err = sd.ls.RestoreSecret(ctx, n.ID)
		cancel()
		if err != nil {
			t.Fatalf("%s RestoreSecret of an environment secret: %v (a deadline here is the request-pool self-deadlock: the named-lock session pins the only connection)", sd.label, err)
		}
	}
}
