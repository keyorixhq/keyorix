package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/coretests/kit"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// The bootstrapped-core fixture, kept free of unexported core symbols so the
// tests that use it can move to internal/core/coretests. The core-free part is
// in internal/core/coretests/kit; coretests has the same wrappers
// (coretests/bootstrapped_core_kit_test.go).

// newBootstrappedCore spins up an in-memory store, runs the production
// BootstrapSystem, and returns the core + storage for RBAC assertions.
func newBootstrappedCore(t *testing.T) (*KeyorixCore, *store.LocalStorage) {
	t.Helper()
	st := kit.MigratedSQLite(t, sqlite.Open(":memory:"))
	c := NewKeyorixCore(st)
	// Registered after the database's Close, so it runs before it: a stamp recorded
	// by ValidateSession/ValidatePAT arms the last-used coalescer, which re-arms its
	// timer after every flush that fails on the closed database and so keeps the
	// whole world reachable for good.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c.StopLastUsed(ctx)
	})
	c.SetBootstrapToken(kit.BootstrapToken)
	_, err := c.BootstrapSystem(context.Background(), &BootstrapRequest{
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
	seedLiveScopeProjects(t, st.DB(), scope.ProjectID)
	require.NoError(t, st.AssignRole(ctx, u.ID, role.ID, scope))
	return u.ID
}

// foldedTestUser builds a models.User with UsernameFolded/EmailFolded populated
// the way core.CreateUser does; see kit.FoldedTestUser.
func foldedTestUser(t *testing.T, username, email string) *models.User {
	t.Helper()
	return kit.FoldedTestUser(t, username, email)
}
