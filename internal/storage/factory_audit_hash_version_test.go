package storage

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// requireAuditHashVersionAddedOnUpgrade models an epoch-14 database holding a
// v2 chain (AUDIT-HASH-V3-1): it migrates, writes chained rows, re-links them
// with the legacy encoding, drops audit_events.hash_version (the epoch-14
// schema), and migrates again. The column must come back with every old row
// NULL, the old chain must verify unchanged, and the next append must be a
// version 3 row that verifies after the v2 rows. relfilenode, when non-nil,
// lets the Postgres twin assert the ADD COLUMN did not rewrite the table.
func requireAuditHashVersionAddedOnUpgrade(t *testing.T, db *gorm.DB, relfilenode func() int64) {
	t.Helper()
	ctx := context.Background()
	f := &DefaultStorageFactory{}
	require.NoError(t, f.migrateDatabase(db))
	require.True(t, columnExists(db, "audit_events", "hash_version"), "a fresh install has the column")

	ls := store.NewLocalStorage(db)
	base := time.Now().UTC()
	for i := range 3 {
		tr := true
		require.NoError(t, ls.LogAuditEvent(ctx, &models.AuditEvent{
			EventType: "secret.read", Description: "pre-upgrade", Success: &tr,
			EventTime: base.Add(time.Duration(i) * time.Second), ActorType: "user",
		}))
	}
	var rows []models.AuditEvent
	require.NoError(t, db.Order("id").Find(&rows).Error)
	prev := rows[0].PrevHash
	for _, r := range rows {
		r.HashVersion = nil
		entry := store.ComputeAuditEntryHash(&r, prev)
		require.NoError(t, db.Model(&models.AuditEvent{}).Where("id = ?", r.ID).
			Updates(map[string]any{"prev_hash": prev, "entry_hash": entry, "hash_version": nil}).Error)
		prev = entry
	}
	if db.Dialector.Name() == "postgres" {
		// The epoch-14 schema has no #6027 trigger either (its WHEN clause
		// reads the column); the upgrade below must install it again.
		require.NoError(t, db.Exec("DROP TRIGGER "+store.AuditHashVersionTrigger+" ON audit_events").Error)
	}
	require.NoError(t, db.Exec("ALTER TABLE audit_events DROP COLUMN hash_version").Error)
	require.False(t, columnExists(db, "audit_events", "hash_version"))

	var before int64
	if relfilenode != nil {
		before = relfilenode()
	}
	require.NoError(t, f.migrateDatabase(db), "the epoch-15 upgrade migration")
	require.True(t, columnExists(db, "audit_events", "hash_version"), "the upgrade adds the column")
	if db.Dialector.Name() == "postgres" {
		var n int64
		require.NoError(t, db.Raw("SELECT count(*) FROM pg_trigger WHERE tgrelid = 'audit_events'::regclass AND tgname = ?", store.AuditHashVersionTrigger).Scan(&n).Error)
		require.EqualValues(t, 1, n, "the upgrade installs the #6027 trigger")
	}
	if relfilenode != nil {
		require.Equal(t, before, relfilenode(), "adding the nullable column must not rewrite audit_events")
	}
	require.NoError(t, f.migrateDatabase(db), "re-running the migration must be a no-op")

	var nonNull int64
	require.NoError(t, db.Raw("SELECT COUNT(*) FROM audit_events WHERE hash_version IS NOT NULL").Scan(&nonNull).Error)
	require.Zero(t, nonNull, "rows written before the upgrade read as NULL")

	ls = store.NewLocalStorage(db)
	v, err := ls.VerifyAuditChain(ctx, nil)
	require.NoError(t, err)
	require.True(t, v.Valid, "the v2 chain verifies after the upgrade: %s", v.Reason)

	tr := true
	require.NoError(t, ls.LogAuditEvent(ctx, &models.AuditEvent{
		EventType: "secret.read", Description: "post-upgrade", Success: &tr,
		EventTime: base.Add(5 * time.Second), ActorType: "user",
	}))
	var got []struct{ HashVersion *int16 }
	require.NoError(t, db.Raw("SELECT hash_version FROM audit_events ORDER BY id").Scan(&got).Error)
	require.Len(t, got, 4)
	require.NotNil(t, got[3].HashVersion)
	require.Equal(t, int16(3), *got[3].HashVersion)

	v, err = ls.VerifyAuditChain(ctx, nil)
	require.NoError(t, err)
	require.True(t, v.Valid, "the mixed v2 then v3 chain verifies: %s", v.Reason)
	require.Equal(t, int64(4), v.ChainedEvents)
}

func TestAuditHashVersion_AddedOnUpgrade_SQLite(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()

	db, err := gormOpenForTest(t, filepath.Join(t.TempDir(), "audit-hash-version.db"))
	require.NoError(t, err)
	requireAuditHashVersionAddedOnUpgrade(t, db, nil)
}

// Postgres twin. Skips without KEYORIX_TEST_PG_DSN; asserts the ADD COLUMN is
// catalog-only (audit_events keeps its relfilenode).
func TestAuditHashVersion_Postgres_AddedOnUpgrade(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()

	db := pgRawOpen(t, pgIsolatedDatabaseDSN(t, pgTestDSN(t)))
	requireAuditHashVersionAddedOnUpgrade(t, db, func() int64 {
		var n int64
		require.NoError(t, db.Raw("SELECT pg_relation_filenode('audit_events')").Scan(&n).Error)
		return n
	})
}
