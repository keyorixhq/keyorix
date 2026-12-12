// jit_group_grant_missing_group_test.go — F-GRANT-1 (SESSION-FABLE-ADR-AUTHZ-1):
// a time-bound group grant (POST /api/v1/groups/{id}/roles with expires_at) for a
// group id that does not exist, or names a soft-deleted group, must be refused and
// leave no group_roles row, as the permanent AssignRoleToGroup already does. A
// stored row would be inherited by a group later created or restored with that id.
package core

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

func TestAssignGroupRoleWithExpiry_RefusesMissingOrDeletedGroup(t *testing.T) {
	w := newParityWorld(t)
	expires := time.Now().Add(time.Hour)
	assign := func(groupID uint) error {
		return w.c.AssignGroupRoleWithExpiry(w.ctx, w.admin, groupID, w.viewerRoleID, Scope{ProjectID: w.projA}, expires, false)
	}
	grants := func(groupID uint) []*storage.GroupRoleGrant {
		t.Helper()
		rows, err := w.st.GetGroupRoleGrants(w.ctx, groupID)
		require.NoError(t, err)
		return rows
	}

	const missing uint = 987654
	err := assign(missing)
	require.Error(t, err, "a time-bound grant to a group id that does not exist was accepted")
	require.ErrorIs(t, err, storage.ErrGroupNotFound)
	require.Empty(t, grants(missing), "a refused grant must leave no group_roles row")

	deleted := w.group("fgrant1-deleted")
	require.NoError(t, w.c.DeleteGroup(w.ctx, w.admin, deleted.ID))
	err = assign(deleted.ID)
	require.Error(t, err, "a time-bound grant to a soft-deleted group was accepted")
	require.ErrorIs(t, err, storage.ErrGroupNotFound)
	require.Empty(t, grants(deleted.ID), "a refused grant must leave no group_roles row")

	live := w.group("fgrant1-live")
	require.NoError(t, assign(live.ID), "the check must not refuse a live group")
	require.Len(t, grants(live.ID), 1)
}
