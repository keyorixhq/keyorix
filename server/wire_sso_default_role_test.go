package main

import (
	"context"
	"errors"
	"reflect"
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

// #6526: start-up refuses an auto-provisioning provider whose default_role the
// login-time verdict calls administrator-tier, including custom roles that
// cfg.Validate cannot see (it has no database).
func TestWireSSODefaultRoleRefusal_RefusesCustomAdminTierRole(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, kxstorage.MigrateExisting(db))
	require.NoError(t, db.Create(&models.Permission{ID: 1, Name: "roles.assign", Resource: "roles", Action: "assign"}).Error)
	for id, name := range map[uint]string{10: "delegator", 11: "system_viewer", 12: "secrets-reader"} {
		require.NoError(t, db.Create(&models.Role{ID: id, Name: name, NameFolded: name,
			AssignableScope: models.RoleAssignableGlobal}).Error)
	}
	require.NoError(t, db.Create(&models.Role{ID: 13, Name: "ops-root", NameFolded: "ops-root",
		BypassesPermissionChecks: true, AssignableScope: models.RoleAssignableGlobal}).Error)
	require.NoError(t, db.Create(&models.RolePermission{RoleID: 10, PermissionID: 1}).Error)

	cfg := &config.Config{}
	cfg.SSO.Enabled = true
	cfg.SSO.Providers = []config.SSOProviderConfig{
		{Name: "okta", AutoProvision: true, DefaultRole: "delegator", ClientSecret: "s3cret-client-value"},
		{Name: "azure", AutoProvision: true, DefaultRole: "ops-root"},
		{Name: "google", AutoProvision: true, DefaultRole: "secrets-reader"},
		{Name: "saml", AutoProvision: true},                             // unset: system_viewer
		{Name: "legacy", AutoProvision: false, DefaultRole: "ops-root"}, // grants nothing
	}
	cw := &coreWiring{cfg: cfg, core: core.NewKeyorixCore(store.NewLocalStorage(db))}

	err = wireSSODefaultRoleRefusal(cw)
	require.Error(t, err)
	msg := err.Error()
	require.Contains(t, msg, config.SSODefaultRoleAdminTierProblem("okta", "delegator"))
	require.Contains(t, msg, config.SSODefaultRoleAdminTierProblem("azure", "ops-root"))
	for _, quiet := range []string{`"google"`, `"saml"`, `"legacy"`, "s3cret-client-value"} {
		require.NotContains(t, msg, quiet)
	}

	cfg.SSO.Providers = cfg.SSO.Providers[2:]
	require.NoError(t, wireSSODefaultRoleRefusal(cw), "non-admin roles and auto_provision off start")

	cfg.SSO.Providers = []config.SSOProviderConfig{{Name: "okta", AutoProvision: true, DefaultRole: "ops-root"}}
	cfg.SSO.Enabled = false
	require.NoError(t, wireSSODefaultRoleRefusal(cw), "a disabled SSO section grants nothing and is not refused")
}

type failingSSODefaultRoleVerdict struct{}

func (failingSSODefaultRoleVerdict) SSODefaultRoleIsAdminTier(context.Context, string) (bool, error) {
	return false, errors.New("database is locked")
}

func TestSSODefaultRoleRefusal_LookupFailureRefusesStart(t *testing.T) {
	sso := config.SSOConfig{Enabled: true, Providers: []config.SSOProviderConfig{{Name: "okta", AutoProvision: true, DefaultRole: "onboarding"}}}
	err := ssoDefaultRoleRefusal(context.Background(), failingSSODefaultRoleVerdict{}, sso)
	require.Error(t, err, "a check that could not run must not let the server start")
	require.Contains(t, err.Error(), `sso provider "okta": could not check whether default_role onboarding is an administrator-tier role`)
	require.Contains(t, err.Error(), "database is locked")
}

func TestWireSSODefaultRoleRefusal_IsAStep(t *testing.T) {
	want := reflect.ValueOf(wireSSODefaultRoleRefusal).Pointer()
	for _, s := range coreWiringSteps {
		if reflect.ValueOf(s).Pointer() == want {
			return
		}
	}
	t.Fatal("wireSSODefaultRoleRefusal is not in coreWiringSteps")
}
