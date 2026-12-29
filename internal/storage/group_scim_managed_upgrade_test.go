package storage

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestGroupSCIMManaged_UpgradeLeavesEveryGroupNative: an install that predates
// groups.scim_managed (#5370, #5363) gains the column on its next boot, and every
// group it already had is native, live or soft-deleted, whatever its audit log says.
// A group the IdP created before the upgrade carries a scim.group_provisioned row;
// it stays native too: the upgrade does not infer ownership from audit rows (rows
// may have been purged, and an ambiguous group must never be one SCIM can rename or
// delete). The docs/UPGRADING.md section "SCIM manages only the groups it created" is the
// operator's path.
func TestGroupSCIMManaged_UpgradeLeavesEveryGroupNative(t *testing.T) {
	db, err := gormOpenForTest(t, filepath.Join(t.TempDir(), "scimgroups.db"))
	require.NoError(t, err)
	runGroupSCIMManagedUpgrade(t, db)
}

// TestGroupSCIMManaged_UpgradeLeavesEveryGroupNative_Postgres is the PostgreSQL twin.
// Skips without KEYORIX_TEST_PG_DSN.
func TestGroupSCIMManaged_UpgradeLeavesEveryGroupNative_Postgres(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()
	runGroupSCIMManagedUpgrade(t, pgRawOpen(t, pgIsolatedDatabaseDSN(t, pgTestDSN(t))))
}

func runGroupSCIMManagedUpgrade(t *testing.T, db *gorm.DB) {
	t.Helper()
	f := &DefaultStorageFactory{}
	require.NoError(t, f.migrateDatabase(db), "initial fresh migration")
	require.True(t, columnExists(db, "groups", "scim_managed"),
		"premise: a fresh install has the column, or dropping it below proves nothing")

	// The schema of an install that predates the column.
	require.NoError(t, db.Exec("ALTER TABLE groups DROP COLUMN scim_managed").Error)
	require.False(t, columnExists(db, "groups", "scim_managed"))

	mk := func(name string, deleted bool) uint {
		now := time.Now()
		var del any
		if deleted {
			del = now
		}
		require.NoError(t, db.Exec("INSERT INTO groups (name, name_folded, description, created_at, updated_at, deleted_at) VALUES (?, ?, '', ?, ?, ?)",
			name, name, now, now, del).Error)
		var id uint
		require.NoError(t, db.Table("groups").Where("name = ?", name).Pluck("id", &id).Error)
		return id
	}
	native := mk("native", false)
	idpMade := mk("idp-made", false) // created by SCIM before the upgrade
	softDeleted := mk("idp-made-deleted", true)
	require.NoError(t, db.Create(&models.AuditEvent{EventType: "scim.group_provisioned",
		Description: fmt.Sprintf("SCIM provisioned group %d (%q) with 0 member(s)", idpMade, "idp-made"), EventTime: time.Now()}).Error)

	require.True(t, tableExists(db, "projects"), "premise: the fixture takes the existing-database path")
	require.NoError(t, f.migrateDatabase(db), "the upgrade must run cleanly")
	require.True(t, columnExists(db, "groups", "scim_managed"))

	managed := func(id uint) bool {
		t.Helper()
		var v []bool
		require.NoError(t, db.Table("groups").Where("id = ?", id).Pluck("scim_managed", &v).Error)
		require.Len(t, v, 1)
		return v[0]
	}
	assert.False(t, managed(native), "a native group stays native")
	assert.False(t, managed(idpMade), "a group with a surviving provisioning row is native too: no audit heuristic")
	assert.False(t, managed(softDeleted), "a soft-deleted group is native")
	var n int64
	require.NoError(t, db.Table("groups").Where("scim_managed = ?", true).Count(&n).Error)
	assert.Zero(t, n, "no group that predates the column is SCIM-managed")

	// After the upgrade the column takes writes both ways, and a rerun changes nothing.
	g := &models.Group{Name: "made-by-scim", NameFolded: "made-by-scim", SCIMManaged: true}
	require.NoError(t, db.Create(g).Error)
	require.NoError(t, f.migrateDatabase(db), "a second boot is a no-op")
	assert.True(t, managed(g.ID), "a SCIM-managed group keeps its marker across a boot")
	assert.False(t, managed(idpMade))
	assert.False(t, managed(mk("after-upgrade", false)), "a group inserted without the column defaults to native")
}
