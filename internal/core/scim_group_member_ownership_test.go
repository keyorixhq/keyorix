// scim_group_member_ownership_test.go — #5370: SCIM group member removal (PATCH
// remove, PUT with a member set that leaves an account out) acted on every member,
// native accounts included. SCIM now manages only the members it owns (scimOwned): a
// native member is kept, and naming one in a PUT member set is refused like a missing
// id. The last-admin guard still runs for the SCIM-managed members it removes. Each
// case runs on SQLite and, when KEYORIX_TEST_PG_DSN is set, on PostgreSQL.
package core

import (
	"context"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const (
	ownNativeID  uint = 31 // a local account (no external id)
	ownSCIMID    uint = 32 // a SCIM-provisioned account
	ownMissingID uint = 4242
	ownGroupID   uint = 7
)

// seedMixedGroup creates the native and the SCIM-managed account and a group holding
// both (created natively, like a group an administrator made in the UI).
func seedMixedGroup(t *testing.T, db *gorm.DB) {
	t.Helper()
	require.NoError(t, db.Create(&models.User{ID: ownNativeID, Username: "native", IsActive: true, AccountState: AccountActive}).Error)
	require.NoError(t, db.Create(&models.User{ID: ownSCIMID, Username: "scim", ExternalID: "00u-scim", IsActive: true, AccountState: AccountActive}).Error)
	require.NoError(t, db.Create(&models.Group{ID: ownGroupID, Name: "mixed", NameFolded: "mixed", SCIMManaged: true}).Error)
	require.NoError(t, db.Create(&models.UserGroup{UserID: ownNativeID, GroupID: ownGroupID}).Error)
	require.NoError(t, db.Create(&models.UserGroup{UserID: ownSCIMID, GroupID: ownGroupID}).Error)
}

func isGroupMember(t *testing.T, db *gorm.DB, userID uint) bool {
	t.Helper()
	var n int64
	require.NoError(t, db.Model(&models.UserGroup{}).Where("user_id = ? AND group_id = ?", userID, ownGroupID).Count(&n).Error)
	return n == 1
}

func TestSCIMGroupPatchRemove_KeepsNativeMember(t *testing.T) {
	scimCumulativeBackends(t, func(t *testing.T, c *KeyorixCore, db *gorm.DB) {
		seedMixedGroup(t, db)
		_, err := c.PatchSCIMGroup(context.Background(), 0, ownGroupID, nil, nil, []uint{ownNativeID, ownSCIMID, ownMissingID})
		require.NoError(t, err, "a removal naming a native or a missing id is a no-op for that id, not an error")
		assert.True(t, isGroupMember(t, db, ownNativeID), "a SCIM PATCH remove must not remove a native member (#5370)")
		assert.False(t, isGroupMember(t, db, ownSCIMID), "the SCIM-managed member is removed")
		// The audit row counts the removals applied: the SCIM member, not the kept native
		// member or the missing id.
		var n int64
		require.NoError(t, db.Model(&models.AuditEvent{}).Where("description = ?", "SCIM patched group 7 (+0/-1 members)").Count(&n).Error)
		assert.Equal(t, int64(1), n, "the audit row must count only the removal applied")
	})
}

// A soft-deleted native account reads as missing (GetUser is soft-delete scoped), so a
// removal naming it must not delete its membership row: RestoreUser reinstates the
// grants a deleted account held, group-derived roles included.
func TestSCIMGroupPatchRemove_KeepsSoftDeletedNativeMembership(t *testing.T) {
	scimCumulativeBackends(t, func(t *testing.T, c *KeyorixCore, db *gorm.DB) {
		seedMixedGroup(t, db)
		require.NoError(t, db.Delete(&models.User{}, ownNativeID).Error)
		_, err := c.PatchSCIMGroup(context.Background(), 0, ownGroupID, nil, nil, []uint{ownNativeID})
		require.NoError(t, err)
		assert.True(t, isGroupMember(t, db, ownNativeID), "a SCIM PATCH remove must not drop a soft-deleted native account's membership")
	})
}

// Naming a native member in a PUT member set of an admin-conferring group is refused
// with the same admin-group error as naming a missing id: 403 vs 400 must not tell the
// token which ids are native members.
func TestSCIMGroupReplace_AdminGroupNamingNativeMemberRefusedLikeMissing(t *testing.T) {
	scimCumulativeBackends(t, func(t *testing.T, c *KeyorixCore, db *gorm.DB) {
		seedAdminRole(t, db)
		seedMixedGroup(t, db)
		require.NoError(t, db.Create(&models.GroupRole{GroupID: ownGroupID, RoleID: 10}).Error)
		_, nativeErr := c.ReplaceSCIMGroup(context.Background(), 0, ownGroupID, "", []uint{ownNativeID})
		_, missingErr := c.ReplaceSCIMGroup(context.Background(), 0, ownGroupID, "", []uint{ownMissingID})
		require.ErrorIs(t, nativeErr, ErrSCIMGroupConfersAdmin)
		require.ErrorIs(t, missingErr, ErrSCIMGroupConfersAdmin)
		assert.Equal(t, missingErr.Error(), nativeErr.Error())
		assert.True(t, isGroupMember(t, db, ownNativeID))
		assert.True(t, isGroupMember(t, db, ownSCIMID), "a refused PUT changes nothing")
	})
}

func TestSCIMGroupReplace_KeepsNativeMemberLeftOut(t *testing.T) {
	scimCumulativeBackends(t, func(t *testing.T, c *KeyorixCore, db *gorm.DB) {
		seedMixedGroup(t, db)
		_, err := c.ReplaceSCIMGroup(context.Background(), 0, ownGroupID, "", nil)
		require.NoError(t, err)
		assert.True(t, isGroupMember(t, db, ownNativeID), "a SCIM PUT with an empty member set must not remove a native member (#5370)")
		assert.False(t, isGroupMember(t, db, ownSCIMID), "the SCIM-managed member left out is removed")
	})
}

// Naming an existing native member in a PUT member set is refused exactly like naming
// a missing id, so the answer does not tell the token which ids are native members.
func TestSCIMGroupReplace_NamingNativeMemberRefusedLikeMissing(t *testing.T) {
	scimCumulativeBackends(t, func(t *testing.T, c *KeyorixCore, db *gorm.DB) {
		seedMixedGroup(t, db)
		_, nativeErr := c.ReplaceSCIMGroup(context.Background(), 0, ownGroupID, "", []uint{ownNativeID, ownSCIMID})
		require.ErrorIs(t, nativeErr, ErrSCIMMemberNotManaged)
		_, missingErr := c.ReplaceSCIMGroup(context.Background(), 0, ownGroupID, "", []uint{ownMissingID, ownSCIMID})
		require.ErrorIs(t, missingErr, ErrSCIMMemberNotManaged)
		assert.True(t, isGroupMember(t, db, ownNativeID))
		assert.True(t, isGroupMember(t, db, ownSCIMID), "a refused PUT changes nothing")
	})
}

// The last-admin guard (SCIM-5) still runs for the SCIM-managed members a request
// removes: the SCIM member who is the only holder of the admin group's role cannot be
// removed by PUT or PATCH, and a native admin in the group is not removed either way.
func TestSCIMGroupRemoval_LastAdminGuardStillRunsForSCIMMembers(t *testing.T) {
	scimCumulativeBackends(t, func(t *testing.T, c *KeyorixCore, db *gorm.DB) {
		ctx := context.Background()
		seedAdminRole(t, db)
		require.NoError(t, db.Create(&models.User{ID: ownSCIMID, Username: "scim", ExternalID: "00u-scim", IsActive: true, AccountState: AccountActive}).Error)
		require.NoError(t, db.Create(&models.Group{ID: ownGroupID, Name: "admins", NameFolded: "admins", SCIMManaged: true}).Error)
		require.NoError(t, db.Create(&models.GroupRole{GroupID: ownGroupID, RoleID: 10}).Error)
		require.NoError(t, db.Create(&models.UserGroup{UserID: ownSCIMID, GroupID: ownGroupID}).Error)

		_, err := c.ReplaceSCIMGroup(ctx, 0, ownGroupID, "", nil)
		require.ErrorIs(t, err, storage.ErrWouldStrandLastAdmin, "removing the last admin through a PUT must be refused")
		_, err = c.PatchSCIMGroup(ctx, 0, ownGroupID, nil, nil, []uint{ownSCIMID})
		require.ErrorIs(t, err, storage.ErrWouldStrandLastAdmin, "removing the last admin through a PATCH must be refused")
		assert.True(t, isGroupMember(t, db, ownSCIMID))

		// With a native admin in the group, the SCIM member may go and the native one stays.
		require.NoError(t, db.Create(&models.User{ID: ownNativeID, Username: "native", IsActive: true, AccountState: AccountActive}).Error)
		require.NoError(t, db.Create(&models.UserGroup{UserID: ownNativeID, GroupID: ownGroupID}).Error)
		_, err = c.ReplaceSCIMGroup(ctx, 0, ownGroupID, "", nil)
		require.NoError(t, err)
		assert.False(t, isGroupMember(t, db, ownSCIMID))
		assert.True(t, isGroupMember(t, db, ownNativeID))
	})
}
