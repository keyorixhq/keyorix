// scim_group_cumulative_last_admin_test.go — #5308: the SCIM group last-admin
// guard checked each removed member on its own, so one PATCH or PUT removing
// every member of the last admin group passed (each check still counted the
// other removed members as surviving admins). The guard now excludes all of a
// request's removals at once. Each case runs on SQLite and, when
// KEYORIX_TEST_PG_DSN is set, on PostgreSQL.
package core

import (
	"context"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// scimCumulativeBackends runs fn once per backend with a fresh core and its DB.
func scimCumulativeBackends(t *testing.T, fn func(t *testing.T, c *KeyorixCore, db *gorm.DB)) {
	t.Run("sqlite", func(t *testing.T) {
		t.Parallel()
		c, db := newSCIMGuardCore(t)
		fn(t, c, db)
	})
	t.Run("postgres", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, i18n.InitializeForTesting())
		dsn := pgIsolatedSchemaDSN(t, pgTestDSN(t))
		db := pgOpen(t, dsn)
		require.NoError(t, db.AutoMigrate(scimLastAdminModels...))
		fn(t, NewKeyorixCore(localstore.NewLocalStorage(db)), db)
	})
}

// seedGlobalAdminGroup makes group groupID confer the install-admin role 10 at
// the global scope and adds members to it. The members hold admin only through
// this group. They are SCIM-provisioned (an external id): SCIM group removals act
// only on the members SCIM manages (#5370), and the guard runs for those.
func seedGlobalAdminGroup(t *testing.T, db *gorm.DB, groupID uint, members ...uint) {
	t.Helper()
	require.NoError(t, db.Create(&models.Group{ID: groupID, Name: "admins-" + string(rune('a'+groupID)), SCIMManaged: true}).Error)
	require.NoError(t, db.Create(&models.GroupRole{GroupID: groupID, RoleID: 10}).Error)
	for _, id := range members {
		require.NoError(t, db.Create(&models.User{ID: id, Username: "u" + string(rune('a'+id)), ExternalID: "00u-" + string(rune('a'+id)), IsActive: true, AccountState: AccountActive}).Error)
		require.NoError(t, db.Create(&models.UserGroup{UserID: id, GroupID: groupID}).Error)
	}
}

func seedAdminRole(t *testing.T, db *gorm.DB) {
	t.Helper()
	require.NoError(t, db.Create(&models.Role{ID: 10, Name: "admin", BypassesPermissionChecks: true}).Error)
}

func scimGroupMemberCount(t *testing.T, c *KeyorixCore, groupID uint) int {
	t.Helper()
	members, err := c.StorageForTesting().ListGroupMembers(context.Background(), groupID)
	require.NoError(t, err)
	return len(members)
}

func TestSCIMGroupCumulativeGuard_PatchRemovingAllGlobalAdminsRefused(t *testing.T) {
	t.Parallel()
	scimCumulativeBackends(t, func(t *testing.T, c *KeyorixCore, db *gorm.DB) {
		seedAdminRole(t, db)
		seedGlobalAdminGroup(t, db, 5, 1, 2)

		_, err := c.PatchSCIMGroup(context.Background(), 9, 5, nil, nil, []uint{1, 2})
		require.Error(t, err, "one PATCH removing every global admin must be refused")
		assert.ErrorIs(t, err, storage.ErrWouldStrandLastAdmin)
		assert.Equal(t, 2, scimGroupMemberCount(t, c, 5), "a refused PATCH removes nobody")
	})
}

func TestSCIMGroupCumulativeGuard_PutRemovingAllGlobalAdminsRefused(t *testing.T) {
	t.Parallel()
	scimCumulativeBackends(t, func(t *testing.T, c *KeyorixCore, db *gorm.DB) {
		seedAdminRole(t, db)
		seedGlobalAdminGroup(t, db, 5, 1, 2)

		_, err := c.ReplaceSCIMGroup(context.Background(), 9, 5, "", nil)
		require.Error(t, err, "one PUT with an empty member list must be refused when it removes every global admin")
		assert.ErrorIs(t, err, storage.ErrWouldStrandLastAdmin)
		assert.Equal(t, 2, scimGroupMemberCount(t, c, 5), "a refused PUT removes nobody")
	})
}

func TestSCIMGroupCumulativeGuard_PatchRemovingAllButOneAdminAllowed(t *testing.T) {
	t.Parallel()
	scimCumulativeBackends(t, func(t *testing.T, c *KeyorixCore, db *gorm.DB) {
		seedAdminRole(t, db)
		seedGlobalAdminGroup(t, db, 5, 1, 2, 3)

		_, err := c.PatchSCIMGroup(context.Background(), 9, 5, nil, nil, []uint{1, 2})
		require.NoError(t, err, "removing all but one admin leaves an admin")
		assert.Equal(t, 1, scimGroupMemberCount(t, c, 5))
	})
}

func TestSCIMGroupCumulativeGuard_PatchRemovingAllProjectAdminsRefused(t *testing.T) {
	t.Parallel()
	scimCumulativeBackends(t, func(t *testing.T, c *KeyorixCore, db *gorm.DB) {
		// Group 5 is project 7's only roles.assign route; no global admin role
		// is involved, so only the project guard can refuse.
		require.NoError(t, db.Create(&models.Project{ID: 7, Name: "p7"}).Error)
		require.NoError(t, db.Create(&models.Permission{ID: 1, Name: permRolesAssign, Resource: "roles", Action: "assign"}).Error)
		require.NoError(t, db.Create(&models.Role{ID: 20, Name: "project-admin"}).Error)
		require.NoError(t, db.Create(&models.RolePermission{RoleID: 20, PermissionID: 1}).Error)
		require.NoError(t, db.Create(&models.Group{ID: 5, Name: "p7-admins", SCIMManaged: true}).Error)
		require.NoError(t, db.Create(&models.GroupRole{GroupID: 5, RoleID: 20, ProjectID: 7}).Error)
		for _, id := range []uint{1, 2} {
			require.NoError(t, db.Create(&models.User{ID: id, Username: "pu" + string(rune('a'+id)), ExternalID: "00u-p" + string(rune('a'+id)), IsActive: true, AccountState: AccountActive}).Error)
			require.NoError(t, db.Create(&models.UserGroup{UserID: id, GroupID: 5}).Error)
		}

		_, err := c.PatchSCIMGroup(context.Background(), 9, 5, nil, nil, []uint{1, 2})
		require.Error(t, err, "one PATCH removing every project admin must be refused")
		assert.ErrorIs(t, err, ErrLastAdminGroupGuard)
		assert.Equal(t, 2, scimGroupMemberCount(t, c, 5), "a refused PATCH removes nobody")

		_, err = c.PatchSCIMGroup(context.Background(), 9, 5, nil, nil, []uint{1})
		require.NoError(t, err, "removing one of two project admins is allowed")
	})
}

// TestSCIMGroupCumulativeGuard_CrossReplicaPostgres is the concurrent case
// (OCT-2 P05 for these guard rows): two replicas, own connections into one
// schema, each PATCH empties a different admin group. Each request alone
// leaves the other group's admins; both together leave none. At most one may
// commit. On Postgres the named (advisory) lock already serializes the two
// requests, and the in-tx fence (row lock on the global admin grants, then the
// same cumulative guard) backs it up; this test does not isolate the fence
// from the named lock.
func TestSCIMGroupCumulativeGuard_CrossReplicaPostgres(t *testing.T) {
	t.Parallel()
	require.NoError(t, i18n.InitializeForTesting())
	base := pgTestDSN(t)
	const trials = 5
	for range trials {
		dsn := pgIsolatedSchemaDSN(t, base)
		setup := pgOpen(t, dsn)
		require.NoError(t, setup.AutoMigrate(scimLastAdminModels...))
		seedAdminRole(t, setup)
		seedGlobalAdminGroup(t, setup, 5, 1, 2)
		seedGlobalAdminGroup(t, setup, 6, 3, 4)

		coreA := NewKeyorixCore(localstore.NewLocalStorage(pgOpen(t, dsn)))
		coreB := NewKeyorixCore(localstore.NewLocalStorage(pgOpen(t, dsn)))
		ctx := context.Background()
		res := raceReplicas(t,
			func() error { _, err := coreA.PatchSCIMGroup(ctx, 9, 5, nil, nil, []uint{1, 2}); return err },
			func() error { _, err := coreB.PatchSCIMGroup(ctx, 9, 6, nil, nil, []uint{3, 4}); return err },
		)

		verifier := pgOpen(t, dsn)
		var left int64
		require.NoError(t, verifier.Model(&models.UserGroup{}).Where("group_id IN ?", []uint{5, 6}).Count(&left).Error)
		require.NotZero(t, left, "both PATCHes committed and left no admin (errA=%v errB=%v)", res.ErrA, res.ErrB)
		assert.False(t, res.ErrA != nil && res.ErrB != nil, "exactly one PATCH may commit, not neither (errA=%v errB=%v)", res.ErrA, res.ErrB)
	}
}
