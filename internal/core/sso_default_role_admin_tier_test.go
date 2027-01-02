package core

// sso_default_role_admin_tier_test.go — #6526. The start-up refusal of an
// auto-provisioning SSO provider's administrator-tier default_role
// (SSODefaultRoleIsAdminTier, called by server wireSSODefaultRoleRefusal) and
// the login-time GroupRoleMap refusal (reconcileSSORoles -> applySSOManagedRole)
// must be the same test. This drives the real login path and the start-up
// helper over one role set on the real store and asserts: refused at login <=>
// refused at start-up. A change to either side alone fails it.

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

func TestSSODefaultRoleIsAdminTier_SameVerdictAsGroupRoleMapAtLogin(t *testing.T) {
	t.Parallel()
	require.NoError(t, i18n.InitializeForTesting())
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.User{}, &models.Role{}, &models.UserRole{}, &models.AuditEvent{},
		&models.SoDPolicy{}, &models.Permission{}, &models.RolePermission{}))
	c := NewKeyorixCore(store.NewLocalStorage(db))
	ctx := context.Background()

	require.NoError(t, db.Create(&models.Permission{ID: 1, Name: permRolesAssign, Resource: "roles", Action: "assign"}).Error)
	require.NoError(t, db.Create(&models.Permission{ID: 2, Name: "secrets.read", Resource: "secrets", Action: "read"}).Error)
	roles := []struct {
		id        uint
		name      string
		bypass    bool
		perm      uint
		adminTier bool
	}{
		{50, "system_admin", true, 0, true}, // canonical name and bypass flag
		{51, "admin", false, 0, true},       // canonical name alone
		{52, "ops-root", true, 0, true},     // custom name, bypass flag
		{53, "delegator", false, 1, true},   // custom name, roles.assign
		{54, "system_viewer", false, 0, false},
		{55, "secrets-reader", false, 2, false},
	}
	for i, r := range roles {
		require.NoError(t, db.Create(&models.Role{ID: r.id, Name: r.name, BypassesPermissionChecks: r.bypass,
			AssignableScope: models.RoleAssignableGlobal}).Error)
		if r.perm != 0 {
			require.NoError(t, db.Create(&models.RolePermission{RoleID: r.id, PermissionID: r.perm}).Error)
		}
		userID := uint(100 + i)
		require.NoError(t, db.Create(&models.User{ID: userID, Username: r.name + "-user"}).Error)

		t.Run(r.name, func(t *testing.T) {
			// Login: the IdP asserts a group mapped to this role.
			p := &SSOProvider{Name: "okta", GroupRoleMap: map[string]string{"idp-group": r.name}}
			require.NoError(t, c.reconcileSSORoles(ctx, p, userID, []string{"idp-group"}, ""))
			var held int64
			require.NoError(t, db.Model(&models.UserRole{}).Where("user_id = ? AND role_id = ?", userID, r.id).Count(&held).Error)
			refusedAtLogin := held == 0

			// Start-up: the same role as an auto-provisioning provider's default_role.
			refusedAtStart, err := c.SSODefaultRoleIsAdminTier(ctx, " "+r.name+" ")
			require.NoError(t, err)

			require.Equal(t, r.adminTier, refusedAtStart, "start-up verdict")
			require.Equal(t, refusedAtLogin, refusedAtStart,
				"group_role_map at login and default_role at start-up must refuse exactly the same roles")
		})
	}

	t.Run("unknown role grants nothing and is not refused", func(t *testing.T) {
		adminTier, err := c.SSODefaultRoleIsAdminTier(ctx, "no-such-role")
		require.NoError(t, err)
		require.False(t, adminTier)
	})
}

// A lookup failure decides nothing: the error reaches the start-up check, which
// refuses to start (fail closed), and is never read as "not admin-tier".
func TestSSODefaultRoleIsAdminTier_LookupFailureIsAnError(t *testing.T) {
	t.Parallel()
	st := new(MockStorage)
	st.On("GetRoleByName", mock.Anything, "system_viewer").Return((*models.Role)(nil), errors.New("database is locked"))
	c := NewKeyorixCore(st)
	adminTier, err := c.SSODefaultRoleIsAdminTier(context.Background(), "")
	require.Error(t, err, "an empty default_role resolves to system_viewer, as JIT provisioning resolves it")
	require.False(t, adminTier)
	require.Contains(t, err.Error(), "database is locked")
}

// Config load has no database, so it applies the name part of
// idpAutoGrantEscalationVerdict with its own copy of the names. It must be
// exactly isAdminRoleName's list, or load and login disagree on which names are
// administrator-tier.
func TestSSOAdminTierRoleNames_EqualCoreAdminRoleNames(t *testing.T) {
	t.Parallel()
	got, want := config.SSOAdminTierRoleNames(), slices.Clone(adminRoleNames)
	slices.Sort(got)
	slices.Sort(want)
	require.Equal(t, want, got)
}
