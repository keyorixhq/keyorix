package core

// INFOSEC-VERSION-RETENTION-1 review (REVIEW-6265-DEEP-1, MEDIUM 1): the deleters
// share legalHoldLockKey, so it no longer serialises two audit-log retention
// purges. Both could read the same previous retention anchor, and the second to
// commit would overwrite the first's cumulative purged count, which the audit
// verification then reads as a truncation. PurgeAuditLogs takes
// auditRetentionPurgeLockKey exclusive before it reads the anchor.
//
// The test holds purge A in its transaction right after its anchor read and purge
// B right after its own, so the interleaving is the bad one: A deletes and commits
// between B's anchor read and B's delete. With the lock B never gets to its read
// while A is open, so the second gate is only reached after A has committed.

import (
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

func TestPurgeAuditLogs_ConcurrentPurgesDoNotLoseThePurgedCount_Postgres(t *testing.T) {
	ctx := context.Background()
	db := pgOpen(t, pgIsolatedSchemaDSN(t, pgTestDSN(t)))
	require.NoError(t, db.AutoMigrate(
		&models.AuditEvent{}, &models.AuditCheckpoint{}, &models.SystemMetadata{}, &models.LegalHold{},
	))
	fixed := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	c := NewKeyorixCore(store.NewLocalStorage(db))
	c.now = func() time.Time { return fixed }
	c.SetAuditCheckpointKey([]byte("reanchor-test-key-32-bytes-long"), "v1")

	// 5 rows older than 30 days (purge A removes them), 3 between 10 and 30 days
	// (only purge B, with the shorter retention, reaches them), 2 recent.
	const oldRows, midRows = 5, 3
	for i := range oldRows {
		logChainedEvent(t, c, "secret.read", fixed.AddDate(0, 0, -40).Add(time.Duration(i)*time.Second))
	}
	for i := range midRows {
		logChainedEvent(t, c, "secret.read", fixed.AddDate(0, 0, -20).Add(time.Duration(i)*time.Second))
	}
	for i := range 2 {
		logChainedEvent(t, c, "secret.read", fixed.Add(-time.Hour+time.Duration(i)*time.Second))
	}
	_, written, err := c.WriteAuditCheckpoint(ctx)
	require.NoError(t, err)
	require.True(t, written)

	var (
		mu                   sync.Mutex
		reads                int
		aPaused, bReached    = make(chan struct{}), make(chan struct{})
		releaseA, releaseB   = make(chan struct{}), make(chan struct{})
		anchorReadInsideTxOf = func(tx *gorm.DB) bool {
			if _, ok := tx.Statement.Dest.(*models.SystemMetadata); !ok {
				return false
			}
			if _, inTx := tx.Statement.ConnPool.(*sql.Tx); !inTx {
				return false
			}
			for _, v := range tx.Statement.Vars {
				if v == auditRetentionAnchorKey {
					return true
				}
			}
			return false
		}
	)
	require.NoError(t, db.Callback().Query().After("gorm:query").Register("test:anchor_gate", func(tx *gorm.DB) {
		if !anchorReadInsideTxOf(tx) {
			return
		}
		mu.Lock()
		reads++
		n := reads
		mu.Unlock()
		switch n {
		case 1:
			close(aPaused)
			<-releaseA
		case 2:
			close(bReached)
			<-releaseB
		}
	}))

	run := func(days int) chan error {
		done := make(chan error, 1)
		go func() {
			_, err := c.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: days})
			done <- err
		}()
		return done
	}
	aDone := run(30)
	select {
	case <-aPaused:
	case <-time.After(30 * time.Second):
		t.Fatal("test bug: purge A never read the anchor inside its transaction")
	}
	bDone := run(10)
	// With the lock B waits for A's commit and cannot reach its anchor read; without
	// it B reads the stale anchor now.
	select {
	case <-bReached:
	case <-time.After(time.Second):
	}
	close(releaseA)
	require.NoError(t, <-aDone)
	close(releaseB)
	require.NoError(t, <-bDone)

	a, err := c.loadAuditRetentionAnchor(ctx)
	require.NoError(t, err)
	require.NotNil(t, a)
	assert.Equal(t, int64(oldRows+midRows), anchorPurgedEvents(a),
		"the anchor's cumulative purged count must hold both purges' rows")
	v, err := c.VerifyAuditChain(ctx)
	require.NoError(t, err)
	assert.True(t, v.Valid, v.Reason)
	assert.Empty(t, v.CheckpointReason)
}
