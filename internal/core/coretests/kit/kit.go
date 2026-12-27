// Package kit holds the core-free test fixtures that both internal/core's
// in-package tests and internal/core/coretests use: a migrated in-memory
// SQLite store, the bootstrap admin's credentials, and user/role seeding.
//
// It must NOT import internal/core: a core in-package test cannot import a
// package that imports core (import cycle in test), and the kit has to serve
// both sides while tests move (CORE-SPLIT plan section 3.1). The core-dependent
// glue (newBootstrappedCore: NewKeyorixCore plus BootstrapSystem) is a short
// wrapper in each of the two test packages instead.
//
// It is test-only: it lives under internal/core/coretests, so the R3 guard
// (internal/core/guards, srcpath.CoreTestOnlyDirs) refuses any import of it
// from a non-test file.
package kit

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/identity"
	kxstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// The bootstrap request newBootstrappedCore sends to BootstrapSystem, shared so
// both test packages seed the same first admin.
const (
	BootstrapToken            = "test-bootstrap-token"
	BootstrapAdminUsername    = "admin"
	BootstrapAdminEmail       = "admin@example.com"
	BootstrapAdminPassword    = "BootstrapPass123!"
	BootstrapAdminDisplayName = "Admin"
)

// MigratedSQLite initialises i18n, opens the in-memory SQLite database that
// memDialector names (sqlitedialect.Open(":memory:")), runs the production
// migration (kxstorage.MigrateExisting) on it and returns the store.
//
// The caller builds the dialector because the SQLite open guard
// (internal/storage TestSQLiteOpenPaths_AllGoThroughTheWriteGate) exempts
// _test.go files and test-fixture directories, not this non-test file: an
// in-memory test database has no write gate to go through.
func MigratedSQLite(t testing.TB, memDialector gorm.Dialector) *store.LocalStorage {
	t.Helper()
	require.NoError(t, i18n.Initialize(&config.Config{
		Locale: config.LocaleConfig{Language: "en", FallbackLanguage: "en"},
	}))

	db, err := gorm.Open(memDialector, &gorm.Config{})
	require.NoError(t, err)
	// A plain ":memory:" DSN gives every pooled connection its own separate,
	// empty database -- cap the pool at 1 so migration and every later query
	// share the single connection that actually has the schema (see
	// internal/testutil/fuzzworld.OpenSQLite for the same constraint).
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, kxstorage.MigrateExisting(db))

	return store.NewLocalStorage(db)
}

// SQLiteTableNames returns every user table name (sqlite_% internal tables
// excluded) present in db.
func SQLiteTableNames(t testing.TB, db *gorm.DB) []string {
	t.Helper()
	var names []string
	require.NoError(t, db.Raw(
		"SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
	).Scan(&names).Error)
	return names
}

// SeedUserWithRole creates a fresh user and assigns it roleName at the given
// scope, bypassing core.CreateUser so no default role is attached.
func SeedUserWithRole(t testing.TB, st *store.LocalStorage, username, roleName string, scope storage.Scope) uint {
	t.Helper()
	ctx := context.Background()
	u, err := st.CreateUser(ctx, FoldedTestUser(t, username, username+"@example.com"))
	require.NoError(t, err)
	role, err := st.GetRoleByName(ctx, roleName)
	require.NoErrorf(t, err, "role %s must be seeded", roleName)
	SeedLiveScopeProjects(t, st.DB(), scope.ProjectID)
	require.NoError(t, st.AssignRole(ctx, u.ID, role.ID, scope))
	return u.ID
}

// FoldedTestUser builds a models.User with UsernameFolded/EmailFolded
// populated the same way core.CreateUser does (internal/core/users.go), for
// fixtures that call st.CreateUser directly instead of going through
// core.CreateUser. Without this, every such user gets an empty EmailFolded
// and collides with any other bypass-created active user under the real
// production schema's partial unique index uniq_users_email_folded_active
// (#117) -- invisible before newBootstrappedCore built its schema from a
// hand-picked AutoMigrate list that never created this index.
func FoldedTestUser(t testing.TB, username, email string) *models.User {
	t.Helper()
	foldedUsername, err := identity.NewFoldedName(username)
	require.NoError(t, err)
	foldedEmail, err := identity.NewFoldedName(email)
	require.NoError(t, err)
	return &models.User{
		Username:       username,
		UsernameFolded: foldedUsername.Folded(),
		Email:          email,
		EmailFolded:    foldedEmail.Folded(),
		IsActive:       true,
	}
}

// SeedLiveScopeProjects makes sure a live projects row exists for each id
// (creating it when absent, keeping one that is there). A scoped role grant
// authorizes only while its project row exists and is live
// (INV-STORE-scoped-grant-needs-live-scope-row), so a fixture that writes a
// user_roles/group_roles row at project N needs project N.
//
// A copy of internal/core live_scope_fixture_test.go seedLiveScopeProjects, which
// stays as it is until the move batch that takes that file to coretests deletes it.
func SeedLiveScopeProjects(t testing.TB, db *gorm.DB, ids ...uint) {
	t.Helper()
	for _, id := range ids {
		if id == 0 { // global: no row
			continue
		}
		require.NoError(t, db.Where(models.Project{ID: id}).
			Attrs(models.Project{Name: fmt.Sprintf("scope-proj-%d", id)}).
			FirstOrCreate(&models.Project{}).Error)
	}
}
