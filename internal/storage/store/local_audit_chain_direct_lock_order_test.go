// local_audit_chain_direct_lock_order_test.go — AUDIT-TAILS-DEC-3: the lock
// order of the Postgres direct append. pg-gated (KEYORIX_TEST_PG_DSN).
package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestDirectAppend_PostgresTwoAppendsPerTxDoNotDeadlock drives the
// interleaving PERF-AUDIT-LOCK-1 found: transaction A appends once (it now
// holds KEYAUDIT to its COMMIT), transaction B in the same process starts its
// append and blocks on KEYAUDIT, then A appends a second time. When the direct
// path held auditChainMu while waiting for KEYAUDIT, B held the mutex, A's
// second append waited for it, and B's append failed at auditWriteTimeout. Both
// transactions append twice (the role-set-replace shape, one row per role); both
// must commit and the chain must verify with all four rows.
//
// B's wait is observed in pg_locks, not timed, so the interleaving is the same
// on every run.
func TestDirectAppend_PostgresTwoAppendsPerTxDoNotDeadlock(t *testing.T) {
	dsn := pgIsolatedSchemaDSN(t, pgTestDSN(t))
	db := pgOpen(t, dsn)
	require.NoError(t, db.AutoMigrate(&models.AuditEvent{}, &models.SecretAccessLog{}))
	ls := NewLocalStorage(db)
	observer := pgOpen(t, dsn)
	ctx := context.Background()

	ev := func(tx string, n int) *models.AuditEvent {
		return &models.AuditEvent{EventType: "role.assigned", Description: fmt.Sprintf("tx %s append %d", tx, n), EventTime: time.Now()}
	}
	twoAppends := func(tx string, between func()) error {
		return ls.WithTransaction(ctx, func(s storage.Storage) error {
			if err := s.LogAuditEvent(ctx, ev(tx, 1)); err != nil {
				return err
			}
			between()
			return s.LogAuditEvent(ctx, ev(tx, 2))
		})
	}

	// pg_locks splits a bigint advisory key into classid (high 32 bits) and objid (low 32).
	// Scoped to this database: other packages' tests take KEYAUDIT on the shared server.
	key := uint64(auditAdvisoryLockKey)
	start := time.Now()
	bErr := make(chan error, 1)
	aErr := twoAppends("A", func() {
		go func() { bErr <- twoAppends("B", func() {}) }()
		require.Eventually(t, func() bool {
			var waiting int64
			err := observer.Raw(`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
				AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
				AND classid::bigint = ? AND objid::bigint = ?`,
				int64(key>>32), int64(key&0xFFFFFFFF)).Scan(&waiting).Error
			return err == nil && waiting == 1
		}, auditWriteTimeout/2, 10*time.Millisecond, "transaction B never waited on KEYAUDIT")
	})
	require.NoError(t, aErr, "transaction A (holds KEYAUDIT, appends again)")
	require.NoError(t, <-bErr, "transaction B (waited on KEYAUDIT while A appended again)")
	assert.Less(t, time.Since(start), auditWriteTimeout, "the two transactions must not wait out the audit write deadline")

	v, err := ls.VerifyAuditChain(ctx, nil)
	require.NoError(t, err)
	assert.True(t, v.Valid, v.Reason)
	assert.Equal(t, int64(4), v.ChainedEvents)
}
