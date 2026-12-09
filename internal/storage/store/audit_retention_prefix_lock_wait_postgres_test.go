package store

// audit_retention_prefix_lock_wait_postgres_test.go — the other direction of
// INV-STORE-22's lock guard (#2633). TestDeleteAuditLogsBefore_HoldsKEYAUDITUntilCommit_Postgres
// proves the purge, once running, holds the KEYAUDIT advisory lock until its
// transaction commits. This one proves the purge WAITS for that lock when another
// replica already holds it: a purge that did not take the lock at all would run
// straight through here.

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testutil/pgdsn"
)

// TestDeleteAuditLogsBefore_WaitsForKeyauditAdvisoryLock_Postgres: while another
// connection (a different replica: its own *gorm.DB, its own LocalStorage and
// mutex) holds the KEYAUDIT transaction-scoped advisory lock that LogAuditEvent
// takes, a purge in the production call shape (inside WithTransaction, where
// auditChainMu is not taken) must block until that transaction ends, then
// complete and delete the old prefix. pg-gated: skips without KEYORIX_TEST_PG_DSN.
func TestDeleteAuditLogsBefore_WaitsForKeyauditAdvisoryLock_Postgres(t *testing.T) {
	// Its own database, not a schema: KEYAUDIT is database-wide (see
	// TestDeleteAuditLogsBefore_HoldsKEYAUDITUntilCommit_Postgres).
	dsn := pgdsn.IsolatedDatabase(t, pgTestDSN(t), "store_keyaudit_purge_wait")
	holderDB := pgOpen(t, dsn)
	purgeDB := pgOpen(t, dsn)
	require.NoError(t, holderDB.AutoMigrate(&models.AuditEvent{}))
	ls := NewLocalStorage(purgeDB)

	now := time.Now().UTC().Truncate(time.Second)
	cutoff := now.Add(-24 * time.Hour)
	appendAuditAt(t, ls, cutoff.Add(-time.Hour), "old")
	appendAuditAt(t, ls, now, "new")

	locked := make(chan struct{})
	release := make(chan struct{})
	holderDone := make(chan error, 1)
	go func() {
		holderDone <- holderDB.Transaction(func(tx *gorm.DB) error {
			if err := tx.Exec("SELECT pg_advisory_xact_lock(?)", int64(auditAdvisoryLockKey)).Error; err != nil {
				return err
			}
			close(locked)
			<-release
			return nil
		})
	}()
	select {
	case <-locked:
	case err := <-holderDone:
		t.Fatalf("lock holder ended before it held KEYAUDIT: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("lock holder did not take KEYAUDIT")
	}

	type purgeResult struct {
		n   int64
		err error
	}
	done := make(chan purgeResult, 1)
	go func() {
		var res purgeResult
		res.err = ls.WithTransaction(context.Background(), func(tx storage.Storage) error {
			var err error
			res.n, _, err = tx.DeleteAuditLogsBefore(context.Background(), cutoff)
			return err
		})
		done <- res
	}()
	select {
	case res := <-done:
		close(release)
		t.Fatalf("DeleteAuditLogsBefore ran while another connection held the KEYAUDIT advisory lock (n=%d err=%v)", res.n, res.err)
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	require.NoError(t, <-holderDone)
	select {
	case res := <-done:
		require.NoError(t, res.err)
		require.Equal(t, int64(1), res.n, "the purge must delete the old prefix once the lock is free")
	case <-time.After(10 * time.Second):
		t.Fatal("DeleteAuditLogsBefore did not complete after the KEYAUDIT advisory lock was released")
	}
}
