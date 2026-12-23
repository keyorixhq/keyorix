package core

// #3359, the mixed-version rollout seen from the core: an epoch-3+ replica's
// retention purge has written a v2 anchor (with the cumulative purged count),
// and a pre-#3258 replica that was already running when the database was
// migrated (the schema-epoch floor 3 only stops new starts) runs its own purge,
// which deletes rows and upserts a v1 anchor in one transaction. On PostgreSQL
// store.EnsureAuditRetentionAnchorTrigger refuses that upsert, so the whole
// purge rolls back: no row is deleted, the v2 anchor and its count survive, the
// chain verifies and a checkpoint still certifies chained + purged.
//
// The trigger tests in internal/storage write hand-made layout literals; this
// one drives the anchor value internal/core really writes (the trigger mirrors
// its "v2" + separator prefix by hand) and the v1 value the older purge wrote
// (auditRetentionAnchorValue), through the real store's transaction. The
// "without the trigger" case shows what the trigger prevents: the same older
// purge commits and the purged count is gone.

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// preV2Purge is the retention purge of a binary from before #3258: it deletes
// the old rows and, in the same transaction, upserts a v1 anchor (no purged
// count) over whatever anchor is there.
func preV2Purge(ctx context.Context, c *KeyorixCore, cutoff time.Time) error {
	return c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		_, a, err := tx.DeleteAuditLogsBefore(ctx, cutoff)
		if err != nil || a == nil {
			return err
		}
		sig := c.signRetentionAnchorWithVersion(a.RowID, a.PrevHash, a.EntryHash, c.auditCkptKeyVersion)
		return tx.SetSystemMetadata(ctx, auditRetentionAnchorKey,
			auditRetentionAnchorValue(a.RowID, a.PrevHash, a.EntryHash, c.auditCkptKeyVersion, sig))
	})
}

func TestAuditRetentionAnchor_PreV2PurgeCannotDropThePurgedCount_Postgres(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T, trigger bool) (*purgeOvertakeEnv, string, int64) {
		t.Helper()
		db := pgOpen(t, pgIsolatedSchemaDSN(t, pgTestDSN(t)))
		env := newPurgeOvertakeEnv(t, db)
		if trigger {
			require.NoError(t, store.EnsureAuditRetentionAnchorTrigger(db))
		}
		res, err := env.c.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 30})
		require.NoError(t, err)
		require.Equal(t, int64(purgeOvertakeOld), res.DeletedCount)
		a, err := env.c.loadAuditRetentionAnchor(ctx)
		require.NoError(t, err)
		require.Equal(t, int64(purgeOvertakeOld), anchorPurgedEvents(a), "precondition: the current purge wrote a v2 anchor with the count")
		var rows int64
		require.NoError(t, db.Model(&models.AuditEvent{}).Count(&rows).Error)
		return env, retentionAnchorRaw(t, db), rows
	}
	// The older replica's purge reaches the two recent rows.
	cutoff := func(env *purgeOvertakeEnv) time.Time { return env.c.now().Add(-30 * time.Minute) }

	t.Run("the older purge rolls back whole and the count survives", func(t *testing.T) {
		env, anchorBefore, rowsBefore := setup(t, true)
		err := preV2Purge(ctx, env.c, cutoff(env))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "refusing to replace the v2 audit retention anchor")
		var rows int64
		require.NoError(t, env.db.Model(&models.AuditEvent{}).Count(&rows).Error)
		assert.Equal(t, rowsBefore, rows, "the older purge's delete must roll back with its anchor write")
		assert.Equal(t, anchorBefore, retentionAnchorRaw(t, env.db))

		v, err := env.c.VerifyAuditChain(ctx)
		require.NoError(t, err)
		assert.True(t, v.Valid, v.Reason)
		cp, written, err := env.c.WriteAuditCheckpoint(ctx)
		require.NoError(t, err)
		require.True(t, written)
		// The two survivors and the purge event, plus the purged rows.
		assert.Equal(t, int64(purgeOvertakeNew+1+purgeOvertakeOld), cp.ChainedEvents)
	})
	t.Run("without the trigger the older purge drops the count", func(t *testing.T) {
		env, _, _ := setup(t, false)
		require.NoError(t, preV2Purge(ctx, env.c, cutoff(env)))
		a, err := env.c.loadAuditRetentionAnchor(ctx)
		require.NoError(t, err)
		require.NotNil(t, a, "the v1 anchor authenticates")
		assert.Zero(t, anchorPurgedEvents(a), "the cumulative purged count is lost: what the trigger prevents")
	})
}

// preV4Purge is the retention purge of a binary from before #5926 (v2 aware,
// v4 unaware): it cannot parse a v4 anchor, so it reads no previous count,
// deletes the old rows and upserts a v2 anchor at the new first survivor.
func preV4Purge(ctx context.Context, c *KeyorixCore, cutoff time.Time) error {
	return c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		_, a, err := tx.DeleteAuditLogsBefore(ctx, cutoff)
		if err != nil || a == nil {
			return err
		}
		sig := c.signRetentionAnchorV2WithVersion(a.RowID, a.PrevHash, a.EntryHash, a.PurgedEvents, c.auditCkptKeyVersion)
		return tx.SetSystemMetadata(ctx, auditRetentionAnchorKey,
			auditRetentionAnchorValueV2(a.RowID, a.PrevHash, a.EntryHash, a.PurgedEvents, c.auditCkptKeyVersion, sig))
	})
}

// REVIEW-5967 F2, the #3359 class for the purged break: the current purge of
// a broken chain wrote a v4 anchor, then a pre-v4 replica still running in the
// rollout purges. With the production trigger its anchor write is refused and
// its whole purge rolls back: rows and the v4 anchor stay, the chain stays
// BROKEN. Without the trigger the same purge commits a v2 anchor and the
// purged break is gone: the erasure the trigger prevents. (Here the verdict
// still reads broken, but only because that purge also lost the cumulative
// purged count and a high-water mark was recorded; on a trail without one the
// review's probe read VALID.)
func TestAuditRetentionAnchor_PreV4PurgeCannotDropThePurgedBreak_Postgres(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T, trigger bool) (*purgeOvertakeEnv, string, int64) {
		t.Helper()
		db := pgOpen(t, pgIsolatedSchemaDSN(t, pgTestDSN(t)))
		env := newPurgeOvertakeEnv(t, db)
		if trigger {
			require.NoError(t, store.EnsureAuditRetentionAnchorTrigger(db))
		}
		var first models.AuditEvent
		require.NoError(t, db.Order("id ASC").First(&first).Error)
		require.NoError(t, db.Model(&models.AuditEvent{}).Where("id = ?", first.ID).Update("description", "forged").Error)
		_, err := env.c.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 30})
		require.NoError(t, err, "retention is a legal duty: the purge still runs on a broken chain")
		raw := retentionAnchorRaw(t, db)
		require.Equal(t, "v4", raw[:2], "precondition: the purge of the broken chain wrote a v4 anchor")
		v, err := env.c.VerifyAuditChain(ctx)
		require.NoError(t, err)
		require.False(t, v.Valid, "precondition: the purged break keeps the chain broken")
		var rows int64
		require.NoError(t, db.Model(&models.AuditEvent{}).Count(&rows).Error)
		return env, raw, rows
	}
	cutoff := func(env *purgeOvertakeEnv) time.Time { return env.c.now().Add(-30 * time.Minute) }

	t.Run("the older purge rolls back whole and the break survives", func(t *testing.T) {
		env, anchorBefore, rowsBefore := setup(t, true)
		err := preV4Purge(ctx, env.c, cutoff(env))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "refusing to replace the v4 audit retention anchor")
		var rows int64
		require.NoError(t, env.db.Model(&models.AuditEvent{}).Count(&rows).Error)
		assert.Equal(t, rowsBefore, rows, "the older purge's delete must roll back with its anchor write")
		assert.Equal(t, anchorBefore, retentionAnchorRaw(t, env.db))
		v, err := env.c.VerifyAuditChain(ctx)
		require.NoError(t, err)
		assert.False(t, v.Valid, "the chain must stay broken")
		assert.Contains(t, v.Reason, "a retention purge removed rows of a broken audit chain")
	})
	t.Run("without the trigger the older purge erases the break", func(t *testing.T) {
		env, _, _ := setup(t, false)
		require.NoError(t, preV4Purge(ctx, env.c, cutoff(env)))
		assert.Equal(t, "v2", retentionAnchorRaw(t, env.db)[:2])
		a, err := env.c.loadAuditRetentionAnchor(ctx)
		require.NoError(t, err)
		require.NotNil(t, a, "the v2 anchor authenticates")
		assert.Nil(t, a.PurgedBreak, "the purged break is gone: what the trigger prevents")
		v, err := env.c.VerifyAuditChain(ctx)
		require.NoError(t, err)
		assert.NotContains(t, v.Reason, "a retention purge removed rows of a broken audit chain")
	})
}

func retentionAnchorRaw(t *testing.T, db *gorm.DB) string {
	t.Helper()
	var m models.SystemMetadata
	require.NoError(t, db.Where("key = ?", auditRetentionAnchorKey).Take(&m).Error)
	return m.Value
}
