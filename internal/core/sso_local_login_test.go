package core

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// grantSSOTestGlobalAdmin gives userID a global admin-tier role (BypassesPermissionChecks,
// ADR-084), directly or through a group.
func grantSSOTestGlobalAdmin(t *testing.T, db *gorm.DB, userID uint, viaGroup bool) {
	t.Helper()
	role := &models.Role{Name: "administrator", NameFolded: "administrator", BypassesPermissionChecks: true}
	require.NoError(t, db.Create(role).Error)
	if !viaGroup {
		require.NoError(t, db.Create(&models.UserRole{UserID: userID, RoleID: role.ID}).Error)
		return
	}
	g := &models.Group{Name: "admins"}
	require.NoError(t, db.Create(g).Error)
	require.NoError(t, db.Create(&models.UserGroup{UserID: userID, GroupID: g.ID}).Error)
	require.NoError(t, db.Create(&models.GroupRole{GroupID: g.ID, RoleID: role.ID}).Error)
}

// TestSSOLocalLogin_RefusalIsClassified: every refusal carries
// ErrLocalLoginSSOManaged for server-side classification, and is none of the
// "no verdict" / storage sentinels (it is a decided refusal, its per-IP slot
// stays spent).
func TestSSOLocalLogin_RefusalIsClassified(t *testing.T) {
	t.Parallel()
	for _, p := range localLoginPaths() {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			c, db, run := p.setup(t)
			claimBySSO(t, c, db)
			err := run()
			require.ErrorIs(t, err, ErrLocalLoginSSOManaged)
			require.NotErrorIs(t, err, ErrLoginNotEvaluated)
			require.NotErrorIs(t, err, ErrLoginPostVerdict)
			require.NotErrorIs(t, err, ErrMFAVerificationStorageFailure)
			require.NotErrorIs(t, err, ErrWebAuthnLoginNotEvaluated)
		})
	}
}

// TestSSOLocalLogin_GlobalAdminKeepsEveryPath is NA-3 option b: an SSO-claimed
// global administrator keeps local sign-in on every path (the break-glass for
// an IdP outage, SSO-4), whether the admin role is direct or group-inherited.
func TestSSOLocalLogin_GlobalAdminKeepsEveryPath(t *testing.T) {
	t.Parallel()
	for _, viaGroup := range []bool{false, true} {
		for _, p := range localLoginPaths() {
			name := p.name + "/direct-role"
			if viaGroup {
				name = p.name + "/group-role"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				c, db, run := p.setup(t)
				claimBySSO(t, c, db)
				grantSSOTestGlobalAdmin(t, db, 1, viaGroup)
				require.NoError(t, run())
				require.Positive(t, countSessions(t, db))
			})
		}
	}
}

// TestSSOLocalLogin_SCIMAndNativeAccountsUnaffected: only the sso: scheme is
// refused. A SCIM account (bare externalId) is outside this rule, as is a
// native account (the calibration in TestSSOClaimedAccount_EveryLocalLoginPathRefused).
func TestSSOLocalLogin_SCIMAndNativeAccountsUnaffected(t *testing.T) {
	t.Parallel()
	for _, p := range localLoginPaths() {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			_, db, run := p.setup(t)
			require.NoError(t, db.Model(&models.User{}).Where("id = ?", 1).Update("external_id", "00u1scimexternal").Error)
			require.NoError(t, run())
		})
	}
}

// TestSSOLocalLogin_RightPasswordCountsLikeWrong: the refused account's right
// password costs the same as a wrong one in the response AND in the lockout
// counter, so the refusal is no password oracle.
func TestSSOLocalLogin_RightPasswordCountsLikeWrong(t *testing.T) {
	t.Parallel()
	c, db, _ := newMFATestCore(t)
	migrateGroupTables(t, db)
	c.loginLockout = fallbackLockoutPolicy
	claimBySSO(t, c, db)
	ctx := context.Background()

	_, wrongErr := c.VerifyPasswordCredentials(ctx, "alice", "not-the-password")
	require.EqualError(t, wrongErr, "invalid credentials")
	require.Equal(t, 1, loadUser(t, db, 1).FailedLoginAttempts)

	_, rightErr := c.VerifyPasswordCredentials(ctx, "alice", mfaTestPassword)
	require.EqualError(t, rightErr, wrongErr.Error())
	require.Equal(t, 2, loadUser(t, db, 1).FailedLoginAttempts, "the right password is counted like a wrong one")
}

var errInjectedGroupRoles = errors.New("injected fault: GetUserGroupRoleIDsAt")

// TestSSOLocalLogin_AdminCheckFailureFailsClosed: when the admin exception
// cannot be decided, no path mints a session, and each reports the class its
// position calls for (before the credential: no verdict, slot back; after a
// verified passkey: post-verdict).
func TestSSOLocalLogin_AdminCheckFailureFailsClosed(t *testing.T) {
	t.Parallel()
	want := map[string]error{
		"password":               ErrLoginNotEvaluated,
		"totp":                   ErrMFAVerificationStorageFailure,
		"webauthn-second-factor": ErrWebAuthnLoginNotEvaluated,
		"webauthn-passwordless":  ErrLoginPostVerdict,
	}
	for _, p := range localLoginPaths() {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			c, db, run := p.setup(t)
			claimBySSO(t, c, db)
			grantSSOTestGlobalAdmin(t, db, 1, false) // would be allowed, if the check could run
			c.storage = hooked(c.storage, &storeHooks{
				GetUserGroupRoleIDsAt: func(_ storage.Storage, _ context.Context, _ uint, _ storage.Scope) ([]uint, error) {
					return nil, errInjectedGroupRoles
				},
			})
			err := run()
			require.ErrorIs(t, err, want[p.name])
			require.NotErrorIs(t, err, ErrLocalLoginSSOManaged)
			require.Zero(t, countSessions(t, db))
		})
	}
}

// TestListSSOAdminsWithLocalLogin: the startup / validate listing names exactly
// the SSO-linked global administrators, not a native admin or an SSO non-admin.
func TestListSSOAdminsWithLocalLogin(t *testing.T) {
	t.Parallel()
	c, db, _ := newMFATestCore(t)
	migrateGroupTables(t, db)
	ctx := context.Background()

	got, err := c.ListSSOAdminsWithLocalLogin(ctx)
	require.NoError(t, err)
	require.Empty(t, got)
	require.Empty(t, SSOAdminLocalLoginWarning(got))

	claimBySSO(t, c, db)
	grantSSOTestGlobalAdmin(t, db, 1, true)
	native := &models.User{ID: 2, Username: "root", UsernameFolded: "root", Email: "r@b.com", EmailFolded: "r@b.com", IsActive: true, AccountState: AccountActive}
	ssoUser := &models.User{ID: 3, Username: "bob", UsernameFolded: "bob", Email: "bob@b.com", EmailFolded: "bob@b.com", IsActive: true, AccountState: AccountActive, ExternalID: ssoExternalID("okta", "okta|bob")}
	require.NoError(t, db.Create(native).Error)
	require.NoError(t, db.Create(ssoUser).Error)
	var role models.Role
	require.NoError(t, db.Where("name = ?", "administrator").First(&role).Error)
	require.NoError(t, db.Create(&models.UserRole{UserID: 2, RoleID: role.ID}).Error)

	got, err = c.ListSSOAdminsWithLocalLogin(ctx)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, uint(1), got[0].ID)
	w := SSOAdminLocalLoginWarning(got)
	require.Contains(t, w, "SECURITY: 1 SSO-linked administrator(s) keep local sign-in")
	require.Contains(t, w, "alice (id 1)")
	require.NotContains(t, w, "root")
	require.NotContains(t, w, "bob")
}
