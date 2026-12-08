package main

import (
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	kxstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// TestWireSSOAdminLocalLoginNotice drives the wiring step against a real store:
// the SSO-linked global administrator is named at startup, the native admin
// and the SSO non-admin are not, and the step never blocks startup.
func TestWireSSOAdminLocalLoginNotice(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, kxstorage.MigrateExisting(db))

	role := &models.Role{Name: "administrator", NameFolded: "administrator", BypassesPermissionChecks: true}
	require.NoError(t, db.Create(role).Error)
	for _, u := range []*models.User{
		{ID: 1, Username: "local-root", UsernameFolded: "local-root", Email: "l@x.io", EmailFolded: "l@x.io", IsActive: true, AccountState: core.AccountActive},
		{ID: 2, Username: "sso-root", UsernameFolded: "sso-root", Email: "s@x.io", EmailFolded: "s@x.io", IsActive: true, AccountState: core.AccountActive, ExternalID: "sso:okta:root"},
		{ID: 3, Username: "sso-member", UsernameFolded: "sso-member", Email: "m@x.io", EmailFolded: "m@x.io", IsActive: true, AccountState: core.AccountActive, ExternalID: "sso:okta:member"},
	} {
		require.NoError(t, db.Create(u).Error)
	}
	require.NoError(t, db.Create(&models.UserRole{UserID: 1, RoleID: role.ID}).Error)
	require.NoError(t, db.Create(&models.UserRole{UserID: 2, RoleID: role.ID}).Error)

	cw := &coreWiring{cfg: &config.Config{}, core: core.NewKeyorixCore(store.NewLocalStorage(db))}
	var stepErr error
	out := captureLogs(func() { stepErr = wireSSOAdminLocalLoginNotice(cw) })
	require.NoError(t, stepErr)
	t.Logf("startup notice:\n%s", out)
	require.Contains(t, out, "SECURITY: 1 SSO-linked administrator(s) keep local sign-in")
	require.Contains(t, out, "sso-root (id 2)")
	require.NotContains(t, out, "local-root")
	require.NotContains(t, out, "sso-member")
}

// A storage failure is logged and startup continues.
func TestWireSSOAdminLocalLoginNotice_StorageErrorDoesNotBlock(t *testing.T) {
	// The storage error text is localised.
	i18n.ResetForTesting()
	t.Cleanup(i18n.ResetForTesting)
	require.NoError(t, i18n.InitializeForTesting())
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{}) // no tables
	require.NoError(t, err)
	cw := &coreWiring{cfg: &config.Config{}, core: core.NewKeyorixCore(store.NewLocalStorage(db))}
	var stepErr error
	out := captureLogs(func() { stepErr = wireSSOAdminLocalLoginNotice(cw) })
	require.NoError(t, stepErr)
	require.Contains(t, out, "the check did not run")
}
