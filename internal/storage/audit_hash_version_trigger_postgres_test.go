package storage

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// #6027: a server at schema epoch 15 stamps every audit row hash_version 3. A
// replica of the previous release that is still running during a rolling
// upgrade appends with the column omitted (NULL), and verification reads the
// chain BROKEN from that row on, permanently. The database must refuse that
// row. The INSERT below is the epoch-14 append's column set, issued on a
// connection of its own like a second replica.
func TestAuditHashVersion_OlderReplicaNullRowAfterV3Refused_Postgres(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()
	dsn := pgIsolatedDatabaseDSN(t, pgTestDSN(t))
	cfg := &config.Config{}
	cfg.Storage.Type = "postgres"
	cfg.Storage.Database.DSN = dsn
	s, err := createStorageClosedAtCleanup(t, cfg)
	require.NoError(t, err)
	ctx := context.Background()
	require.NoError(t, s.LogAuditEvent(ctx, &models.AuditEvent{EventType: "secret.read", EventTime: time.Now()}))

	db := pgRawOpen(t, dsn)
	var before int64
	require.NoError(t, db.Raw("SELECT count(*) FROM audit_events WHERE hash_version = 3").Scan(&before).Error)
	require.Positive(t, before, "fixture: the upgraded server wrote a version 3 row")
	err = db.Exec(`INSERT INTO audit_events (event_type, event_time, actor_type, success, prev_hash, entry_hash)
VALUES ('secret.read', now(), 'user', true, 'prev', 'entry')`).Error
	require.Error(t, err, "an older replica's NULL hash_version row after a version 3 row was stored: the chain is now BROKEN for good")
	require.Contains(t, err.Error(), "SQLSTATE 23514")
	var nulls int64
	require.NoError(t, db.Raw("SELECT count(*) FROM audit_events WHERE hash_version IS NULL").Scan(&nulls).Error)
	require.Zero(t, nulls, "no NULL hash_version row may be left behind")

	v, err := s.VerifyAuditChain(ctx, nil)
	require.NoError(t, err)
	require.True(t, v.Valid, v.Reason)
}
