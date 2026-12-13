// group_join_group_lock_test.go — GRANT-GROUP-LOCK-1, the membership siblings of
// the group-grant race (group_grant_group_lock_test.go has the harness). A
// membership add's group check is the storage write's own (AddUserToGroup refuses
// a missing or soft-deleted group on the same handle), but it ran under no lock
// DeleteGroup takes: the native join and the SSO join took the group key only in
// tx, a different Postgres advisory lock from DeleteGroup's named lock, and a
// SCIM PUT/PATCH that both removes and adds members commits its adds after the
// guard locks with no group lock at all. A delete committing between the check
// and the insert left a membership in the deleted group, which RestoreGroup
// brings back. Each case parks the add at the group's named key while the harness
// deletes the group; on main the add never asked for the key and committed first.
package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func (w *groupLockWorld) user(t *testing.T, name, externalID string) uint {
	t.Helper()
	u := models.User{
		Username: name, UsernameFolded: name, Email: name + "@example.com", EmailFolded: name + "@example.com",
		ExternalID: externalID, IsActive: true, AccountState: AccountActive,
	}
	require.NoError(t, w.db.Create(&u).Error)
	return u.ID
}

func (w *groupLockWorld) memberships(t *testing.T, userID uint) int64 {
	t.Helper()
	var n int64
	require.NoError(t, w.db.Model(&models.UserGroup{}).Where("user_id = ? AND group_id = ?", userID, w.groupID).Count(&n).Error)
	return n
}

// requireJoinRefused asserts the add was refused for the deleted group and left
// no membership row.
func requireJoinRefused(t *testing.T, w *groupLockWorld, err error, userID uint) {
	t.Helper()
	require.Error(t, err, "a membership add to a group deleted while it waited for the group lock was accepted")
	require.ErrorIs(t, err, storage.ErrGroupNotFound)
	require.Zero(t, w.memberships(t, userID), "a refused add must leave no membership row in the deleted group")
}

func deleteUnderLock(w *groupLockWorld) func(ctx context.Context) error {
	return func(ctx context.Context) error { return w.deleter.DeleteGroup(ctx, w.groupID) }
}

func TestAddUserToGroup_GroupDeletedWhileJoinWaitsForLock_IsRefused(t *testing.T) {
	forEachGroupLockLeg(t, func(t *testing.T, w *groupLockWorld) {
		uid := w.user(t, "ggl1-join", "")
		err := opParkedAtGroupLock(t, w, func(ctx context.Context, b *KeyorixCore) error {
			return b.AddUserToGroup(ctx, 0, false, uid, w.groupID, 0)
		}, deleteUnderLock(w))
		requireJoinRefused(t, w, err, uid)
	})
}

func TestAddUserToGroupSSOGrant_GroupDeletedWhileJoinWaitsForLock_IsRefused(t *testing.T) {
	forEachGroupLockLeg(t, func(t *testing.T, w *groupLockWorld) {
		uid := w.user(t, "ggl1-sso", "")
		err := opParkedAtGroupLock(t, w, func(ctx context.Context, b *KeyorixCore) error {
			_, err := b.addUserToGroupSSOGrant(ctx, uid, w.groupID)
			return err
		}, deleteUnderLock(w))
		requireJoinRefused(t, w, err, uid)
	})
}

// TestSCIMGroupSplitAdd_GroupDeletedWhileAddWaitsForLock_IsRefused: a PUT and a
// PATCH that remove a current member and add another are split (removal first,
// owed; the adds after the guard locks). The removal commits; the adds park at the
// group key, the group is deleted, and the adds must be refused as commit 2 of a
// partial mutation.
func TestSCIMGroupSplitAdd_GroupDeletedWhileAddWaitsForLock_IsRefused(t *testing.T) {
	ops := map[string]func(ctx context.Context, b *KeyorixCore, groupID, oldID, newID uint) error{
		"PUT": func(ctx context.Context, b *KeyorixCore, groupID, _, newID uint) error {
			_, err := b.ReplaceSCIMGroup(ctx, 0, groupID, "", []uint{newID})
			return err
		},
		"PATCH": func(ctx context.Context, b *KeyorixCore, groupID, oldID, newID uint) error {
			_, err := b.PatchSCIMGroup(ctx, 0, groupID, nil, []uint{newID}, []uint{oldID})
			return err
		},
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			forEachGroupLockLeg(t, func(t *testing.T, w *groupLockWorld) {
				oldID := w.user(t, "ggl1-scim-old", "scim-old")
				newID := w.user(t, "ggl1-scim-new", "scim-new")
				require.NoError(t, w.db.Create(&models.UserGroup{UserID: oldID, GroupID: w.groupID}).Error)
				err := opParkedAtGroupLock(t, w, func(ctx context.Context, b *KeyorixCore) error {
					return op(ctx, b, w.groupID, oldID, newID)
				}, deleteUnderLock(w))
				requireJoinRefused(t, w, err, newID)
				pm, ok := AsPartialMutationError(err)
				require.True(t, ok, "the refused adds are commit 2 of a split request: %v", err)
				require.Equal(t, "member removal", pm.Applied)
				require.Zero(t, w.memberships(t, oldID), "fixture: commit 1 (the removal) applied")
			})
		})
	}
}

// TestGroupJoin_ParkedJoinToLiveGroup_Commits is the control: the same harness
// without the delete, so the parking itself refuses nothing.
func TestGroupJoin_ParkedJoinToLiveGroup_Commits(t *testing.T) {
	forEachGroupLockLeg(t, func(t *testing.T, w *groupLockWorld) {
		uid := w.user(t, "ggl1-live", "")
		err := opParkedAtGroupLock(t, w, func(ctx context.Context, b *KeyorixCore) error {
			return b.AddUserToGroup(ctx, 0, false, uid, w.groupID, 0)
		}, func(context.Context) error { return nil })
		require.NoError(t, err)
		require.EqualValues(t, 1, w.memberships(t, uid))
	})
}
