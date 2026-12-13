package core

// group_member_added_noop_row_test.go — AUDIT-ROWS-TAILS-1 (#5425 part 1).
// storage.AddUserToGroup is idempotent: an existing (user, group, project)
// membership is a silent no-op. Both audited join paths wrote their
// group.member_added row (and the SSO reconcile counted the group as added) on
// every nil return, so a membership that already existed got a second row
// claiming it was added. The SSO case is reachable without any admin action:
// two logins of the same user both read the user's groups before either takes
// the user's lock, and both "add" the group. Red on main: two rows for one
// membership, and the reconcile reports +1 on both logins.

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// noopRowsUser creates a plain active user the joins below can target.
func noopRowsUser(t *testing.T, w *ssoRowsWorld) uint {
	t.Helper()
	u := &models.User{Username: "noop-rows", UsernameFolded: "noop-rows", Email: "noop-rows@example.test", EmailFolded: "noop-rows@example.test", IsActive: true, AccountState: "active"}
	require.NoError(t, w.db.Create(u).Error)
	return u.ID
}

// reconcileAddFromStaleSnapshot runs the SSO add step as a login whose snapshot
// of the user's groups predates the other login's commit (currentSet empty).
func reconcileAddFromStaleSnapshot(w *ssoRowsWorld, uid uint) *ssoReconcileReport {
	r := &ssoReconcileReport{}
	w.c.reconcileSSOGroupAdditions(context.Background(), uid,
		map[uint]bool{ssoRowsGroupID: true}, map[uint]bool{}, map[uint]string{ssoRowsGroupID: "engineers"}, r)
	return r
}

// Two SSO logins of one user from the same stale snapshot, one after the other:
// one membership, one row, and only the first reconcile counts it as added.
func TestSSOReconcile_AlreadyMember_NoSecondAddedRow(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		uid := noopRowsUser(t, w)

		first := reconcileAddFromStaleSnapshot(w, uid)
		require.Empty(t, first.failures)
		require.Equal(t, 1, first.added)

		second := reconcileAddFromStaleSnapshot(w, uid)
		require.Empty(t, second.failures)
		require.Zero(t, second.added, "a membership that already existed was not added by this login")

		require.EqualValues(t, 1, w.memberships(uid))
		require.Len(t, w.events(EventGroupMemberAdded), 1, "exactly one group.member_added row for the one membership")
	})
}

// The same two logins running concurrently: whichever takes the user's lock
// second finds the membership and writes nothing.
func TestSSOReconcile_ConcurrentLoginsSameGroup_OneAddedRow(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		uid := noopRowsUser(t, w)

		var wg sync.WaitGroup
		reports := make([]*ssoReconcileReport, 2)
		for i := range reports {
			wg.Go(func() { reports[i] = reconcileAddFromStaleSnapshot(w, uid) })
		}
		wg.Wait()

		added := 0
		for _, r := range reports {
			require.Empty(t, r.failures)
			added += r.added
		}
		require.Equal(t, 1, added, "the two reconciles together added one membership")
		require.EqualValues(t, 1, w.memberships(uid))
		require.Len(t, w.events(EventGroupMemberAdded), 1, "exactly one group.member_added row for the one membership")
	})
}

// The admin path: a repeated AddUserToGroup is a success with no second row; a
// project-scoped membership next to the global one is a real insert with its row.
func TestAddUserToGroup_AlreadyMember_NoSecondAddedRow(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		uid := noopRowsUser(t, w)
		ctx := context.Background()

		require.NoError(t, w.c.AddUserToGroup(ctx, 0, false, uid, ssoRowsGroupID, 0))
		require.NoError(t, w.c.AddUserToGroup(ctx, 0, false, uid, ssoRowsGroupID, 0), "re-adding a member stays a success")
		require.EqualValues(t, 1, w.memberships(uid))
		require.Len(t, w.events(EventGroupMemberAdded), 1, "the repeated add changed nothing and must not be recorded")

		require.NoError(t, w.db.Create(&models.Project{ID: 7, Name: "p7"}).Error)
		require.NoError(t, w.c.AddUserToGroup(ctx, 0, false, uid, ssoRowsGroupID, 7))
		require.EqualValues(t, 2, w.memberships(uid), "a project-scoped membership is a separate row")
		require.Len(t, w.events(EventGroupMemberAdded), 2, "a real insert next to the global membership is recorded")
	})
}
