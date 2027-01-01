package core

// #6330: an audit purge on a new replica is refused while an older replica is
// registered and live, because the v4p retention anchor the purge writes is not
// parseable by an older build. The refusal comes before anything is written; with
// no older replica (or no registry identity) the purge is unchanged.

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

var newReplica = ReplicaIdentity{ID: "new-replica", BuildVersion: "v1.2.0", SchemaEpoch: 22}

// registerReplica writes another replica's row through the registry, as its own
// heartbeat would.
func registerReplica(t *testing.T, c *KeyorixCore, id, build string, epoch int, seen time.Time) {
	t.Helper()
	require.NoError(t, c.storage.RecordServerReplicaHeartbeat(context.Background(), &models.ServerReplica{
		ReplicaID: id, BuildVersion: build, SchemaEpoch: epoch, StartedAt: seen, LastHeartbeat: seen,
	}))
}

func auditRowCount(t *testing.T, w *mintWorld) int64 {
	t.Helper()
	var n int64
	require.NoError(t, w.open().Table("audit_events").Count(&n).Error)
	return n
}

// withRegistry adds the registry table to a mint world, whose schema is the
// handful of audit tables only.
func withRegistry(t *testing.T, w *mintWorld) {
	t.Helper()
	require.NoError(t, w.open().AutoMigrate(&models.ServerReplica{}))
}

// purgeCore is a keyed core on a fresh connection, registered as newReplica.
func purgeCore(t *testing.T, w *mintWorld) *KeyorixCore {
	t.Helper()
	withRegistry(t, w)
	c := casReplica(t, w.open())
	c.SetReplicaIdentity(newReplica)
	return c
}

func TestPurgeAuditLogs_RefusedWhileOlderReplicaLive(t *testing.T) {
	mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
		ctx := context.Background()
		w := newWorld(t)
		seedAnchoredUnboundTrail(t, w)
		c := purgeCore(t, w)
		anchorBefore, _, err := c.storage.GetSystemMetadata(ctx, auditRetentionAnchorKey)
		require.NoError(t, err)
		rowsBefore := auditRowCount(t, w)

		now, err := c.RetentionNow(ctx)
		require.NoError(t, err)
		registerReplica(t, c, "old-replica", "v1.1.0", 21, now)

		_, err = c.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 30})
		require.ErrorIs(t, err, ErrOlderReplicaLive)
		assert.Contains(t, err.Error(), "old-replica")
		assert.Contains(t, err.Error(), "v1.1.0")
		assert.Equal(t, rowsBefore, auditRowCount(t, w), "the refused purge deleted nothing")
		anchorAfter, _, err := c.storage.GetSystemMetadata(ctx, auditRetentionAnchorKey)
		require.NoError(t, err)
		assert.Equal(t, anchorBefore, anchorAfter, "the refused purge left the anchor alone")
	})
}

func TestPurgeAuditLogs_RunsWhenNoOlderReplicaIsLive(t *testing.T) {
	mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
		ctx := context.Background()
		w := newWorld(t)
		seedAnchoredUnboundTrail(t, w)
		c := purgeCore(t, w)
		now, err := c.RetentionNow(ctx)
		require.NoError(t, err)
		// Not older: the same build, a newer build, and an older one that has been
		// silent past the TTL.
		registerReplica(t, c, "same", newReplica.BuildVersion, newReplica.SchemaEpoch, now)
		registerReplica(t, c, "newer", "v1.3.0", 22, now)
		registerReplica(t, c, "gone", "v1.0.0", 20, now.Add(-2*replicaLiveTTL))

		res, err := c.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 30})
		require.NoError(t, err)
		assert.Positive(t, res.DeletedCount)
	})
}

// With no replica identity the core neither registers nor checks, so an old row
// is not a refusal: the behaviour of every core built without a registry.
func TestPurgeAuditLogs_NoIdentityNoCheck(t *testing.T) {
	mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
		ctx := context.Background()
		w := newWorld(t)
		seedAnchoredUnboundTrail(t, w)
		withRegistry(t, w)
		c := casReplica(t, w.open())
		now, err := c.RetentionNow(ctx)
		require.NoError(t, err)
		registerReplica(t, c, "old-replica", "v1.1.0", 21, now)

		res, err := c.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 30})
		require.NoError(t, err)
		assert.Positive(t, res.DeletedCount)
	})
}

// The heartbeat is what makes a replica visible: after it runs, another replica
// sees this one, and a newer replica's purge is refused.
func TestReplicaHeartbeat_MakesAnOlderReplicaVisible(t *testing.T) {
	mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
		ctx := context.Background()
		w := newWorld(t)
		seedAnchoredUnboundTrail(t, w)
		withRegistry(t, w)
		older := casReplica(t, w.open())
		older.SetReplicaIdentity(ReplicaIdentity{ID: "old-replica", BuildVersion: "v1.1.0", SchemaEpoch: 21})
		require.NoError(t, older.RecordReplicaHeartbeat(ctx))
		require.NoError(t, older.RecordReplicaHeartbeat(ctx), "the second beat updates the row")

		c := purgeCore(t, w)
		_, err := c.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 30})
		require.ErrorIs(t, err, ErrOlderReplicaLive)

		now, err := c.RetentionNow(ctx)
		require.NoError(t, err)
		rows, err := c.storage.ListServerReplicasSeenSince(ctx, now.Add(-replicaLiveTTL))
		require.NoError(t, err)
		require.Len(t, rows, 1, "one row per replica however often it beats")
		assert.Equal(t, "old-replica", rows[0].ReplicaID)
	})
}

func TestReplicaOlderThan(t *testing.T) {
	self := ReplicaIdentity{ID: "s", BuildVersion: "v1.2.0", SchemaEpoch: 22}
	for name, tc := range map[string]struct {
		other models.ServerReplica
		want  bool
	}{
		"lower epoch":               {models.ServerReplica{BuildVersion: "v1.2.0", SchemaEpoch: 21}, true},
		"higher epoch":              {models.ServerReplica{BuildVersion: "v1.1.0", SchemaEpoch: 23}, false},
		"same epoch older tag":      {models.ServerReplica{BuildVersion: "v1.1.9", SchemaEpoch: 22}, true},
		"same epoch same tag":       {models.ServerReplica{BuildVersion: "v1.2.0", SchemaEpoch: 22}, false},
		"same epoch newer tag":      {models.ServerReplica{BuildVersion: "v1.10.0", SchemaEpoch: 22}, false},
		"same epoch dev build":      {models.ServerReplica{BuildVersion: "dev", SchemaEpoch: 22}, true},
		"same epoch unparsable tag": {models.ServerReplica{BuildVersion: "abc123", SchemaEpoch: 22}, true},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, replicaOlderThan(tc.other, self))
		})
	}
	dev := ReplicaIdentity{ID: "d", BuildVersion: "dev", SchemaEpoch: 22}
	assert.True(t, replicaOlderThan(models.ServerReplica{BuildVersion: "v1.2.0", SchemaEpoch: 22}, dev),
		"a dev build cannot be ordered against a tag, so it is refused rather than guessed")
	assert.False(t, replicaOlderThan(models.ServerReplica{BuildVersion: "dev", SchemaEpoch: 22}, dev))
}

// A purge that cannot tell whether an older replica is running does not run. The
// registry is made unreadable for real: its table is gone.
func TestPurgeAuditLogs_RefusedWhenRegistryUnreadable(t *testing.T) {
	mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
		ctx := context.Background()
		w := newWorld(t)
		seedAnchoredUnboundTrail(t, w)
		c := purgeCore(t, w)
		require.NoError(t, w.open().Exec("DROP TABLE server_replicas").Error)
		rowsBefore := auditRowCount(t, w)

		_, err := c.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 30})
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrOlderReplicaLive, "an unreadable registry is a fault, not a finding")
		assert.Contains(t, err.Error(), "cannot read the replica registry")
		assert.Equal(t, rowsBefore, auditRowCount(t, w), "the refused purge deleted nothing")
	})
}

// The purge's own mock-level contract: the check asks the registry for rows seen
// within the TTL of the database clock, and does not list anything without an
// identity.
func TestRefuseWhileOlderReplicaLive_AsksForTheTTLWindow(t *testing.T) {
	m := &storagetest.MockStorage{}
	c := NewKeyorixCore(m)
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	c.SetClockForTesting(func() time.Time { return now })
	m.On("ListServerReplicasSeenSince", context.Background(), now.Add(-replicaLiveTTL)).Return([]models.ServerReplica{}, nil).Once()

	require.NoError(t, c.refuseWhileOlderReplicaLive(context.Background(), "audit log purge"), "no identity, no listing")
	c.SetReplicaIdentity(newReplica)
	require.NoError(t, c.refuseWhileOlderReplicaLive(context.Background(), "audit log purge"))
	m.AssertExpectations(t)
}
