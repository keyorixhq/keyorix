// group_member_added_noop_test.go: adding a membership that already exists
// changes nothing, so it writes no group.member_added row and the SSO reconcile
// does not count it as an addition (#5425). Both the SSO grant
// (addUserToGroupSSOGrant, reached through reconcileSSOGroupAdditions with a
// stale current set, as two concurrent logins of the same user see it) and the
// admin AddUserToGroup used to log and count the no-op.
package core

import (
	"context"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGroupMemberAdded_ExistingMembershipWritesNoRow(t *testing.T) {
	ctx := context.Background()

	membersOf := func(t *testing.T, c *KeyorixCore, groupID uint) int {
		t.Helper()
		ms, err := c.storage.ListGroupMembers(ctx, groupID)
		require.NoError(t, err)
		return len(ms)
	}
	fixture := func(t *testing.T, name string) (*KeyorixCore, uint, uint) {
		t.Helper()
		c := newPreFixOrderingCore(t)
		seedDefaultCatalog(t, c)
		u, err := c.storage.CreateUser(ctx, &models.User{Username: name, Email: name + "@x.io", AccountState: AccountActive, IsActive: true})
		require.NoError(t, err)
		g, err := c.storage.CreateGroup(ctx, &models.Group{Name: name + "-grp", NameFolded: name + "-grp"})
		require.NoError(t, err)
		return c, u.ID, g.ID
	}

	t.Run("SSO group grant applied twice", func(t *testing.T) {
		c, uid, gid := fixture(t, "sso-twice")
		desired := map[uint]bool{gid: true}
		names := map[uint]string{gid: "sso-twice-grp"}
		r := &ssoReconcileReport{}
		for range 2 {
			// the current set each login read before the other's grant committed
			c.reconcileSSOGroupAdditions(ctx, uid, desired, map[uint]bool{}, names, r)
		}
		require.Empty(t, r.failures)
		assert.Equal(t, 1, membersOf(t, c, gid))
		assert.Equal(t, 1, countAuditEvents(t, c, EventGroupMemberAdded), "the second grant inserted nothing, so it writes no row")
		assert.Equal(t, 1, r.added, "the second grant is not an addition")
	})

	t.Run("admin AddUserToGroup applied twice", func(t *testing.T) {
		c, uid, gid := fixture(t, "admin-twice")
		for range 2 {
			require.NoError(t, c.AddUserToGroup(ctx, 0, false, uid, gid, 0), "an existing membership stays a success")
		}
		assert.Equal(t, 1, membersOf(t, c, gid))
		assert.Equal(t, 1, countAuditEvents(t, c, EventGroupMemberAdded), "the second add inserted nothing, so it writes no row")
	})
}
