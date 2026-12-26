package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// FABLE-INFOSEC-HA-1 F2 (decision D4): two replicas on one PostgreSQL
// database, each with its own connection and its own clock. Replica B's clock
// is 40 days ahead. An audit purge with 30-day retention lands on B. Before the
// fix B took the cutoff from its own clock and deleted events written today,
// inside the retention window; the purge's own anchor then made the deletion
// look sanctioned. The cutoff now comes from the database's clock, so B deletes
// only what is older than 30 days by that clock.
func TestAuditPurge_ReplicaClockAheadKeepsRowsInsideWindow_Postgres(t *testing.T) {
	ctx := context.Background()
	dsn := pgIsolatedSchemaDSN(t, pgTestDSN(t))
	dbA := pgOpen(t, dsn)
	require.NoError(t, dbA.AutoMigrate(
		&models.AuditEvent{}, &models.AuditCheckpoint{}, &models.SystemMetadata{}, &models.LegalHold{},
	))
	// Replica A's clock is right: the test host and the database share one.
	today := time.Now().UTC()
	key := []byte("reanchor-test-key-32-bytes-long")

	a := NewKeyorixCore(store.NewLocalStorage(dbA))
	a.now = func() time.Time { return today }
	a.SetAuditCheckpointKey(key, "v1")

	// Replica B's host clock, and with it its core clock, runs 40 days ahead.
	b := NewKeyorixCore(store.NewLocalStorage(pgOpen(t, dsn)))
	b.now = func() time.Time { return today.AddDate(0, 0, 40) }
	setRetentionHostClock(t, func() time.Time { return time.Now().AddDate(0, 0, 40) })
	b.SetAuditCheckpointKey(key, "v1")

	// Three events 40 days old by the right clock (outside the window), then
	// five written today, certified by a checkpoint.
	for range 3 {
		logChainedEvent(t, a, "secret.read", today.AddDate(0, 0, -40))
	}
	for range 5 {
		logChainedEvent(t, a, "secret.read", today)
	}
	_, written, err := a.WriteAuditCheckpoint(ctx)
	require.NoError(t, err)
	require.True(t, written)

	res, err := b.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 30})
	require.NoError(t, err)
	assert.Equal(t, int64(3), res.DeletedCount,
		"the purge on the replica whose clock is 40 days ahead deleted %d rows (cutoff %s); only the 3 rows older than 30 days by the database clock may go",
		res.DeletedCount, res.CutoffTime.Format(time.RFC3339))
	assert.WithinDuration(t, today.AddDate(0, 0, -30), res.CutoffTime, 5*time.Minute,
		"the cutoff follows the database clock, not replica B's")

	v, err := a.VerifyAuditChain(ctx)
	require.NoError(t, err)
	assert.True(t, v.Valid, "the surviving chain verifies after the purge: %s", v.Reason)
}

// TestAuditPurge_SQLiteKeepsHostClock: on SQLite the database runs on this
// host, so the cutoff stays the core's clock (the existing single-node
// behaviour, unchanged by D4).
func TestAuditPurge_SQLiteKeepsHostClock(t *testing.T) {
	ctx := context.Background()
	c, _, fixed := newReanchorTestCore(t)
	for range 2 {
		logChainedEvent(t, c, "secret.read", fixed.AddDate(0, 0, -40))
	}
	logChainedEvent(t, c, "secret.read", fixed)
	res, err := c.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 30})
	require.NoError(t, err)
	assert.Equal(t, int64(2), res.DeletedCount)
	assert.True(t, res.CutoffTime.Equal(fixed.AddDate(0, 0, -30)), "cutoff %s follows the host clock", res.CutoffTime)
}
