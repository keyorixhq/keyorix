package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/identity"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// The role-name rule (#5909): names are unique ignoring case, the READ lookup
// (GET /api/v1/roles/by-name, storage.GetRoleByNameFolded) folds, and every path
// that turns a name into a grant, invitation, SSO mapping or admin check stays
// exact (storage.GetRoleByName). If the exact one ever folded, an SSO mapping or
// a grant saying "Admin" would silently become the admin role.

func TestRoleNameRule_ReadFoldsGrantPathsAreExact(t *testing.T) {
	ctx := context.Background()
	c, st := newBootstrappedCore(t)

	// A non-ASCII role name: core's name rule is ASCII for new roles, but a name
	// stored before it (or through the storage constructor) still has to look up.
	fn, err := identity.NewFoldedName("Ärzte Team")
	require.NoError(t, err)
	r, err := st.CreateRole(ctx, fn, "")
	require.NoError(t, err)

	t.Run("read lookup folds and shows the stored spelling", func(t *testing.T) {
		for typed, want := range map[string]string{
			"Admin": "admin", "ADMIN": "admin", "admin": "admin",
			"ärzte team": "Ärzte Team", "ÄRZTE TEAM": "Ärzte Team", "Ärzte Team": "Ärzte Team",
		} {
			got, gerr := st.GetRoleByNameFolded(ctx, typed)
			require.NoError(t, gerr, typed)
			assert.Equal(t, want, got.Name, typed)
		}
		got, err := st.GetRoleByNameFolded(ctx, "ÄRZTE TEAM")
		require.NoError(t, err)
		assert.Equal(t, r.ID, got.ID)
	})

	t.Run("read lookup of an absent or unfoldable name is not found", func(t *testing.T) {
		for _, typed := range []string{"no_such_role", "adm in", "admin\x00"} {
			_, gerr := st.GetRoleByNameFolded(ctx, typed)
			assert.ErrorIs(t, gerr, storage.ErrRoleNotFound, "%q", typed)
		}
	})

	t.Run("the exact lookup does not fold", func(t *testing.T) {
		for _, typed := range []string{"Admin", "ADMIN", "ärzte team"} {
			_, gerr := st.GetRoleByName(ctx, typed)
			assert.ErrorIs(t, gerr, storage.ErrRoleNotFound, "%q", typed)
		}
	})

	t.Run("a role grant saying Admin resolves to nothing", func(t *testing.T) {
		u := mustCreateRoleRuleUser(t, c, st, "grant.target")
		err := c.AssignRoleToUser(ctx, u.Email, "Admin")
		require.Error(t, err)
		assert.ErrorIs(t, err, storage.ErrRoleNotFound)
		assertHoldsNoAdmin(t, c, u.Email)
	})

	t.Run("an SSO role mapping saying Admin resolves to nothing", func(t *testing.T) {
		u := mustCreateRoleRuleUser(t, c, st, "sso.target")
		p := &SSOProvider{Name: "corp", GroupRoleMap: map[string]string{"engineers": "Admin"}}
		require.NoError(t, c.reconcileSSORoles(ctx, p, u.ID, []string{"engineers"}, ""),
			"a mapping naming a role that does not exist is a config fact, skipped")
		assertHoldsNoAdmin(t, c, u.Email)
	})
}

func mustCreateRoleRuleUser(t *testing.T, c *KeyorixCore, _ *store.LocalStorage, name string) *userRef {
	t.Helper()
	u, err := c.CreateUser(context.Background(), &CreateUserRequest{Username: name, Email: name + "@example.com", DisplayName: name, Password: canonPassword})
	require.NoError(t, err)
	return &userRef{ID: u.ID, Email: u.Email}
}

type userRef struct {
	ID    uint
	Email string
}

func assertHoldsNoAdmin(t *testing.T, c *KeyorixCore, email string) {
	t.Helper()
	roles, err := c.ListUserRolesByEmail(context.Background(), email)
	require.NoError(t, err)
	for _, r := range roles {
		assert.NotEqual(t, "admin", r.Name, "the typed spelling must not have become the admin role")
	}
}
