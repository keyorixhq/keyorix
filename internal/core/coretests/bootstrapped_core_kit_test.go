package coretests

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/core/coretests/kit"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// The bootstrapped-core fixture of internal/core, for the tests that move here
// from package core. The core-free part is in internal/core/coretests/kit;
// internal/core has the same wrappers (internal/core/bootstrapped_core_kit_test.go).

// newBootstrappedCore spins up an in-memory store, runs the production
// BootstrapSystem, and returns the core + storage for RBAC assertions.
func newBootstrappedCore(t *testing.T) (*core.KeyorixCore, *store.LocalStorage) {
	t.Helper()
	st := kit.MigratedSQLite(t, sqlite.Open(":memory:"))
	c := core.NewKeyorixCore(st)
	// Registered after the database's Close, so it runs before it (see the same
	// fixture in internal/core).
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c.StopLastUsed(ctx)
	})
	c.SetBootstrapToken(kit.BootstrapToken)
	_, err := c.BootstrapSystem(context.Background(), &core.BootstrapRequest{
		Username: kit.BootstrapAdminUsername, Email: kit.BootstrapAdminEmail, Password: kit.BootstrapAdminPassword,
		DisplayName: kit.BootstrapAdminDisplayName, Token: kit.BootstrapToken,
	})
	require.NoError(t, err)
	return c, st
}

// seedUserWithRole creates a fresh user and assigns it roleName at the given
// scope, bypassing core.CreateUser so no default role is attached. It stays in this
// _test.go file, not the kit: server/faultops TestPartialCommit_EveryUserCreateSiteHandlesLostAck
// treats every user insert in a non-test internal/core file as a production site.
func seedUserWithRole(t *testing.T, st *store.LocalStorage, username, roleName string, scope storage.Scope) uint {
	t.Helper()
	ctx := context.Background()
	u, err := st.CreateUser(ctx, foldedTestUser(t, username, username+"@example.com"))
	require.NoError(t, err)
	role, err := st.GetRoleByName(ctx, roleName)
	require.NoErrorf(t, err, "role %s must be seeded", roleName)
	kit.SeedLiveScopeProjects(t, st.DB(), scope.ProjectID)
	require.NoError(t, st.AssignRole(ctx, u.ID, role.ID, scope))
	return u.ID
}

// foldedTestUser builds a models.User with UsernameFolded/EmailFolded populated
// the way core.CreateUser does; see kit.FoldedTestUser.
func foldedTestUser(t *testing.T, username, email string) *models.User {
	t.Helper()
	return kit.FoldedTestUser(t, username, email)
}

// Used by the files the W3 move batches bring here from internal/core; until the
// first of them lands these keep the unused linter quiet.
var (
	_ = newBootstrappedCore
	_ = seedUserWithRole
	_ = foldedTestUser
)
