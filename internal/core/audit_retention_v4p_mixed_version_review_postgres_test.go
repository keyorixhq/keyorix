package core

// #6330, pinned (AUDIT-RESTART-REVIEW-1): with anchor publication on, every
// purge of the current binary writes the v4p retention-anchor layout, healthy
// chain or not, and stores it under the "v4" tag. A replica of the release
// before (v4 aware, v4p unaware) still running in the rollout cannot parse
// it: it purges as from no anchor, its walk finds the first surviving row
// unlinked, and it signs a v4 anchor carrying that purged break.
// store.EnsureAuditRetentionAnchorTrigger compares only the tag, so on
// PostgreSQL the write is accepted, and from then on the chain reads BROKEN in
// the current binary too, the publication fact gone with the v4p anchor. The
// v2 and v1 overwrites are refused (audit_retention_anchor_mixed_version_postgres_test.go);
// this one is not. The test pins today's behaviour: when #6330 is fixed it
// goes red and is turned around.

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// preV4PPurge is the retention purge of a binary from before #6278 (v4
// aware, v4p unaware): it cannot parse the v4p anchor, so it walks the rows
// it removes as from no anchor, deletes them and upserts an unbound v4 anchor
// with the purged break that walk found and no previous count.
func preV4PPurge(ctx context.Context, c *KeyorixCore, cutoff time.Time) (*storage.AuditPurgedBreak, error) {
	var brk *storage.AuditPurgedBreak
	err := c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		walk, err := c.walkPurgedPrefix(ctx, tx, nil, cutoff, nil)
		if err != nil {
			return err
		}
		_, a, err := tx.DeleteAuditLogsBefore(ctx, cutoff)
		if err != nil || a == nil {
			return err
		}
		brk = nextPurgedBreak(nil, walk, a.RowID)
		var b storage.AuditPurgedBreak
		if brk != nil {
			b = *brk
		}
		sig := c.signRetentionAnchorV4WithVersion("", a.RowID, a.PrevHash, a.EntryHash, a.PurgedEvents, b, c.auditCkptKeyVersion)
		return tx.SetSystemMetadata(ctx, auditRetentionAnchorKey,
			auditRetentionAnchorValueV4("", a.RowID, a.PrevHash, a.EntryHash, a.PurgedEvents, b, c.auditCkptKeyVersion, sig))
	})
	return brk, err
}

func TestRestartReview_Issue6330_OlderReplicaV4PurgeOverV4PIsAccepted_Postgres(t *testing.T) {
	ctx := context.Background()
	db := pgOpen(t, pgIsolatedSchemaDSN(t, pgTestDSN(t)))
	env := newPurgeOvertakeEnv(t, db)
	require.NoError(t, store.EnsureAuditRetentionAnchorTrigger(db))
	require.True(t, env.c.writeAuditEventFull(ctx, auditAnchorPublicationMarkerEvent, nil, nil, nil, "", "publication on"))
	marker, err := env.c.auditAnchorMarkerID(ctx)
	require.NoError(t, err)
	require.NotZero(t, marker)

	// The current replica's purge of a healthy chain writes v4p.
	_, err = env.c.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 30})
	require.NoError(t, err)
	raw := retentionAnchorRaw(t, db)
	require.Equal(t, "v4\x1f", raw[:3], "precondition: stored under the v4 tag")
	require.Len(t, strings.Split(raw, auditRetentionAnchorSep), 12, "precondition: the v4p layout")
	v, err := env.c.VerifyAuditChain(ctx)
	require.NoError(t, err)
	require.True(t, v.Valid, "precondition: the chain verifies after the healthy purge: %s", v.Reason)

	// The older replica purges the next rows; the trigger lets it through.
	brk, err := preV4PPurge(ctx, env.c, env.c.now().Add(-30*time.Minute))
	require.NoError(t, err, "the tag-only trigger accepts a v4 anchor over a v4p one (#6330)")
	require.NotNil(t, brk, "the walk from no anchor breaks at the first surviving row")
	raw = retentionAnchorRaw(t, db)
	assert.Equal(t, "v4\x1f", raw[:3])
	assert.Len(t, strings.Split(raw, auditRetentionAnchorSep), 11, "the v4p anchor was replaced by a v4 one")

	a, err := env.c.loadAuditRetentionAnchor(ctx)
	require.NoError(t, err)
	require.NotNil(t, a, "the v4 anchor authenticates: same key")
	require.NotNil(t, a.PurgedBreak, "the anchor now carries a purged break")
	assert.Equal(t, *brk, *a.PurgedBreak)
	assert.Zero(t, a.PublicationSince, "the publication fact went with the v4p anchor")
	v, err = env.c.VerifyAuditChain(ctx)
	require.NoError(t, err)
	assert.False(t, v.Valid, "the current binary reads the trail BROKEN from now on")
	assert.Contains(t, v.Reason, "a retention purge removed rows of a broken audit chain")
}
