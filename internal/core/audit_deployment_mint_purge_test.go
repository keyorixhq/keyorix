package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestBindAuditDeployment_PurgeMovesAnchorDuringMint runs the real
// PurgeAuditLogs, on its own connection, between the mint's read of the
// retention anchor and its re-signed write: the mint must not overwrite the
// purge's newer anchor with the older one it read. It loses the
// compare-and-set, binds again over the new anchor, and the trail verifies
// bound. On PostgreSQL the purge runs inside the mint's transaction (after
// the id row); on SQLite, where that transaction holds the only write lock,
// it runs just before it.
func TestBindAuditDeployment_PurgeMovesAnchorDuringMint(t *testing.T) {
	mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
		ctx := context.Background()
		w := newWorld(t)
		c := w.core(true)
		now := time.Now().UTC()
		for i := range 3 {
			logChainedEvent(t, c, "secret.read", now.AddDate(0, 0, -(50+i)))
		}
		for i := range 3 {
			logChainedEvent(t, c, "secret.read", now.AddDate(0, 0, -(35+i)))
		}
		for range 4 {
			logChainedEvent(t, c, "secret.read", now)
		}
		_, written, err := c.WriteAuditCheckpoint(ctx)
		require.NoError(t, err)
		require.True(t, written)
		res, err := c.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 45})
		require.NoError(t, err)
		require.Equal(t, int64(3), res.DeletedCount)
		_, written, err = c.WriteAuditCheckpoint(ctx)
		require.NoError(t, err)
		require.True(t, written)
		c.SetAuditIncrementalVerification(time.Hour, 1)
		_, err = c.RunAuditVerificationTick(ctx)
		require.NoError(t, err)
		w.verify(true, false)

		step := "row"
		if t.Name() == "TestBindAuditDeployment_PurgeMovesAnchorDuringMint/sqlite" {
			step = "read"
		}
		purger := w.core(true)
		var purged int64
		var purgeErr error
		mint := w.core(true)
		mint.auditDeploymentMintHook = func(s string) error {
			if s != step || purged != 0 || purgeErr != nil {
				return nil
			}
			pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			r, err := purger.PurgeAuditLogs(pctx, AuditLogRetentionConfig{RetentionDays: 30})
			if err != nil {
				purgeErr = err
				return nil
			}
			purged = r.DeletedCount
			return nil
		}
		b, err := mint.BindAuditDeployment(ctx)
		require.NoError(t, err)
		require.NoError(t, purgeErr)
		require.Equal(t, int64(3), purged, "the purge must run inside the mint's window")
		require.Empty(t, b.Refused)
		require.True(t, b.Minted)
		assert.Equal(t, int64(1), w.state().markers)
		w.verify(true, true)
	})
}

// TestBindAuditDeployment_FirstPurgeDuringMintNoPriorAnchor is the case
// above on an install that has never purged into the chained region: no
// retention anchor exists when the mint reads, so it has none to re-sign by
// compare-and-set. The first purge then stores one inside the mint's window;
// the mint must notice the anchor row appeared, bind again over it, and the
// trail must verify bound online and offline.
func TestBindAuditDeployment_FirstPurgeDuringMintNoPriorAnchor(t *testing.T) {
	mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
		ctx := context.Background()
		w := newWorld(t)
		c := w.core(true)
		now := time.Now().UTC()
		for i := range 3 {
			logChainedEvent(t, c, "secret.read", now.AddDate(0, 0, -(35+i)))
		}
		for range 4 {
			logChainedEvent(t, c, "secret.read", now)
		}
		_, written, err := c.WriteAuditCheckpoint(ctx)
		require.NoError(t, err)
		require.True(t, written)
		c.SetAuditIncrementalVerification(time.Hour, 1)
		_, err = c.RunAuditVerificationTick(ctx)
		require.NoError(t, err)
		_, found, err := w.core(true).storage.GetSystemMetadata(ctx, auditRetentionAnchorKey)
		require.NoError(t, err)
		require.False(t, found, "the premise: no retention anchor before the mint")
		w.verify(true, false)

		step := "row"
		if t.Name() == "TestBindAuditDeployment_FirstPurgeDuringMintNoPriorAnchor/sqlite" {
			step = "read"
		}
		purger := w.core(true)
		var purged int64
		var purgeErr error
		mint := w.core(true)
		mint.auditDeploymentMintHook = func(s string) error {
			if s != step || purged != 0 || purgeErr != nil {
				return nil
			}
			pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			r, err := purger.PurgeAuditLogs(pctx, AuditLogRetentionConfig{RetentionDays: 30})
			if err != nil {
				purgeErr = err
				return nil
			}
			purged = r.DeletedCount
			return nil
		}
		b, err := mint.BindAuditDeployment(ctx)
		require.NoError(t, err)
		require.NoError(t, purgeErr)
		require.Equal(t, int64(3), purged, "the purge must run inside the mint's window")
		require.Empty(t, b.Refused)
		require.True(t, b.Minted)
		assert.Equal(t, int64(1), w.state().markers)
		w.verify(true, true)
	})
}
