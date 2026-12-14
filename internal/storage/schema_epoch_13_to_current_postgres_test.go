package storage

// PG-PROOF-PILOT-1: an epoch-13 PostgreSQL database upgrades to the current
// epoch. Epoch 14 added groups.scim_managed (SCIM-GROUP-OWNERSHIP-3); the
// SQLite epoch test starts from a recorded "0" and the PG column test never
// records an epoch, so this is the one that starts from a recorded 13 on a
// real server. Skipped without KEYORIX_TEST_PG_DSN.

import (
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestSchemaEpoch_Postgres_Epoch13UpgradesToCurrent_GroupsStayNative(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()

	require.GreaterOrEqual(t, currentSchemaEpoch, 14, "premise: epoch 14 added groups.scim_managed")
	db := pgRawOpen(t, pgIsolatedDatabaseDSN(t, pgTestDSN(t)))

	f := &DefaultStorageFactory{}
	require.NoError(t, f.migrateDatabase(db), "initial fresh migration")

	// What an epoch-13 install looks like: the column is absent and the
	// recorded epoch is 13.
	require.NoError(t, db.Exec("ALTER TABLE groups DROP COLUMN scim_managed").Error)
	require.NoError(t, db.Exec("UPDATE system_metadata SET value = ? WHERE key = ?", "13", schemaEpochMetadataKey).Error)
	now := time.Now()
	require.NoError(t, db.Exec("INSERT INTO groups (name, name_folded, description, created_at, updated_at) VALUES ('pre-upgrade', 'pre-upgrade', '', ?, ?)", now, now).Error)

	var before models.SystemMetadata
	require.NoError(t, db.Where("key = ?", schemaEpochMetadataKey).Take(&before).Error)
	require.Equal(t, "13", before.Value, "setup: the recorded epoch is 13")
	require.False(t, columnExists(db, "groups", "scim_managed"), "setup: the column is absent")

	require.NoError(t, f.migrateDatabase(db), "the epoch-13 database must upgrade")

	var after models.SystemMetadata
	require.NoError(t, db.Where("key = ?", schemaEpochMetadataKey).Take(&after).Error)
	assert.Equal(t, strconv.Itoa(currentSchemaEpoch), after.Value, "the epoch advances to the current one")
	require.True(t, columnExists(db, "groups", "scim_managed"))

	var managed []bool
	require.NoError(t, db.Table("groups").Where("name = ?", "pre-upgrade").Pluck("scim_managed", &managed).Error)
	require.Len(t, managed, 1)
	assert.False(t, managed[0], "a group created before the upgrade is native")
}
