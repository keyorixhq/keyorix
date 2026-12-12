package core

// group_member_removed_noop_row_test.go — AUDIT-ROWS-TAILS-1 item 4 (sweep of
// #5425). storage.RemoveUserFromGroup ignores RowsAffected: removing a
// membership that does not exist is a silent no-op, and RemoveUserFromGroup
// owed its group.member_removed row on every nil return, so a removal that
// changed nothing (a repeated removal, or a user who was never a member) was
// recorded as one. Red on main: a second row for the one membership removed.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const groupMemberRemovedEventType = "group.member_removed"

// A removal that deletes the membership is recorded once; repeating it, or
// removing a user who was never a member, is a success with no row.
func TestRemoveUserFromGroup_NotAMember_NoRemovedRow(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		uid := noopRowsUser(t, w)
		ctx := context.Background()

		require.NoError(t, w.c.AddUserToGroup(ctx, 0, false, uid, ssoRowsGroupID, 0))
		require.NoError(t, w.c.RemoveUserFromGroup(ctx, 0, uid, ssoRowsGroupID, 0))
		require.Zero(t, w.memberships(uid))
		require.Len(t, w.events(groupMemberRemovedEventType), 1, "the removal that deleted the membership is recorded")

		require.NoError(t, w.c.RemoveUserFromGroup(ctx, 0, uid, ssoRowsGroupID, 0), "repeating a removal stays a success")
		require.Len(t, w.events(groupMemberRemovedEventType), 1, "a repeated removal changed nothing and must not be recorded")

		stranger := &models.User{Username: "never-member", UsernameFolded: "never-member", Email: "never-member@example.test", EmailFolded: "never-member@example.test", IsActive: true, AccountState: "active"}
		require.NoError(t, w.db.Create(stranger).Error)
		require.NoError(t, w.c.RemoveUserFromGroup(ctx, 0, stranger.ID, ssoRowsGroupID, 0))
		require.Len(t, w.events(groupMemberRemovedEventType), 1, "removing a user who was never a member must not be recorded")
	})
}

// A membership of a soft-deleted group is still a stored row a restore brings
// back, so removing it is a change and keeps its row.
func TestRemoveUserFromGroup_DeletedGroupMembership_StillRecorded(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		uid := noopRowsUser(t, w)
		ctx := context.Background()

		require.NoError(t, w.c.AddUserToGroup(ctx, 0, false, uid, ssoRowsGroupID, 0))
		require.NoError(t, w.db.Delete(&models.Group{}, ssoRowsGroupID).Error)
		err := w.c.RemoveUserFromGroup(ctx, 0, uid, ssoRowsGroupID, 0)
		if err != nil {
			require.EqualValues(t, 1, w.memberships(uid), "a refused removal leaves the membership")
			require.Empty(t, w.events(groupMemberRemovedEventType))
			return
		}
		require.Zero(t, w.memberships(uid))
		require.Len(t, w.events(groupMemberRemovedEventType), 1, "removing a deleted group's stored membership is a change")
	})
}
