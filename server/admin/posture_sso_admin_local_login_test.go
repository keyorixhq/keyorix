package admin

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/identity"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// ssoAdminLocalLoginReport seeds the given global administrators plus one SSO
// non-admin ("sso-member") and runs collectSSOAdminLocalLoginPosture.
func ssoAdminLocalLoginReport(t *testing.T, specs ...adminSpec) *postureReport {
	t.Helper()
	cfg := writeSecureBaselineConfig(t)
	report := &postureReport{}
	err := withUsableStorage(cfg, func(store corestorage.Storage) error {
		ctx := context.Background()
		roleName, err := identity.NewFoldedName("admin")
		if err != nil {
			return err
		}
		role, err := store.CreateRole(ctx, roleName, "install administrator")
		if err != nil {
			return err
		}
		if err := store.SetRoleBypassesPermissionChecks(ctx, role.ID, true); err != nil {
			return err
		}
		if _, err := store.CreateUser(ctx, &models.User{
			Username: "sso-member", UsernameFolded: "sso-member", Email: "m@x.io", EmailFolded: "m@x.io",
			IsActive: true, AccountState: core.AccountActive, ExternalID: "sso:okta:member",
		}); err != nil {
			return err
		}
		for _, s := range specs {
			u, err := store.CreateUser(ctx, &models.User{
				Username: s.name, UsernameFolded: s.name, Email: s.name + "@x.io", EmailFolded: s.name + "@x.io",
				IsActive: true, AccountState: core.AccountActive, ExternalID: s.externalID,
			})
			if err != nil {
				return err
			}
			if err := store.AssignRole(ctx, u.ID, role.ID, corestorage.Scope{}); err != nil {
				return err
			}
		}
		return collectSSOAdminLocalLoginPosture(ctx, core.NewKeyorixCore(store), report)
	})
	require.NoError(t, err)
	return report
}

// NA-3 b: an SSO-linked administrator keeps local sign-in, so validate --posture
// names it (a WARN, never a counted deviation). Native and SCIM administrators
// and SSO non-admins are not listed.
func TestCollectSSOAdminLocalLoginPosture(t *testing.T) {
	t.Run("SSO-linked admin is named", func(t *testing.T) {
		report := ssoAdminLocalLoginReport(t, adminSpec{"local-root", ""}, adminSpec{"sso-root", "sso:okta:abc"})
		require.Len(t, report.warnings, 1)
		assert.Contains(t, report.warnings[0], "sso-root (id ")
		assert.Contains(t, report.warnings[0], "keep local sign-in")
		assert.NotContains(t, report.warnings[0], "local-root")
		assert.NotContains(t, report.warnings[0], "sso-member")
		assert.Empty(t, report.deviations, "a WARN must not be a counted deviation")
	})
	t.Run("native and SCIM admins only do not warn", func(t *testing.T) {
		report := ssoAdminLocalLoginReport(t, adminSpec{"local-root", ""}, adminSpec{"scim-root", "scim-ext-1"})
		assert.Empty(t, report.warnings)
		assert.Empty(t, report.deviations)
	})
}
