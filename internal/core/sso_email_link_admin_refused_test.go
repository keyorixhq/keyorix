package core

// sso_email_link_admin_refused_test.go — INFOSEC-SSO-ADMIN-LINK-1 (decision D-1,
// chain C-1 of FABLE-INFOSEC-REDTEAM-1). An identity provider that asserts the
// verified email of a never-federated local account holding an administrator-tier
// role must not claim that account: no link, no session, no JIT fallback, one
// failed audit row, and the browser sees the same text as an unknown identity.
//
// RED on main: resolveSSOUser claimed the administrator's account for the
// provider and the login minted a session (MFA-enabled account, no local MFA).
//
// Both login paths are driven end to end with the real store (ssoRowsWorld):
// SAML (CompleteSAML) and OIDC (CompleteSSO) on SQLite, SAML on PostgreSQL when
// KEYORIX_TEST_PG_DSN is set. The effect is read back from the tables.

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// Spelled out so this file compiles against the tree before the fix and its red
// run is behavioural.
const (
	ssoLinkAdminRefusedEventType = "auth.sso_link_admin_refused"
	// The exact text server/http/handlers' safeSSOErrors reflects to the browser
	// for an unknown identity.
	ssoNoAccountMatchesText = "no Keyorix account matches this SSO identity"
)

const (
	ssoAdminRoleID       = 30
	ssoGranterRoleID     = 31
	ssoAdminGroupID      = 20
	ssoRolesAssignPermID = 40
)

// adminRoles adds an admin-bypass role and a non-bypass role that carries
// roles.assign (the two non-name branches of idpAutoGrantEscalationVerdict).
func (w *ssoRowsWorld) adminRoles() {
	w.t.Helper()
	require.NoError(w.t, w.db.Create(&models.Role{ID: ssoAdminRoleID, Name: "breakglass_admin", NameFolded: "breakglass_admin",
		BypassesPermissionChecks: true, AssignableScope: models.RoleAssignableAny}).Error)
	require.NoError(w.t, w.db.Create(&models.Role{ID: ssoGranterRoleID, Name: "granter", NameFolded: "granter",
		AssignableScope: models.RoleAssignableAny}).Error)
	require.NoError(w.t, w.db.Create(&models.Permission{ID: ssoRolesAssignPermID, Name: permRolesAssign, Resource: "roles", Action: "assign"}).Error)
	require.NoError(w.t, w.db.Create(&models.RolePermission{RoleID: ssoGranterRoleID, PermissionID: ssoRolesAssignPermID}).Error)
}

// localAccount creates a never-federated, MFA-enabled local account with the
// given stored address (EmailFolded is always the folded IdP address).
func (w *ssoRowsWorld) localAccount(email, externalID string) *models.User {
	w.t.Helper()
	u := &models.User{Username: "breakglass", UsernameFolded: "breakglass", Email: email, EmailFolded: jitMintEmail,
		DisplayName: "Local admin", IsActive: true, AccountState: "active", MFAEnabled: true, ExternalID: externalID}
	require.NoError(w.t, w.db.Create(u).Error)
	return u
}

func (w *ssoRowsWorld) reload(id uint) models.User {
	w.t.Helper()
	var u models.User
	require.NoError(w.t, w.db.First(&u, id).Error)
	return u
}

func (w *ssoRowsWorld) userCount() int64 {
	w.t.Helper()
	var n int64
	require.NoError(w.t, w.db.Model(&models.User{}).Count(&n).Error)
	return n
}

// requireAdminLinkRefused asserts every effect of a refused claim of account id.
func (w *ssoRowsWorld) requireAdminLinkRefused(t *testing.T, id uint, session *models.Session, err error) {
	t.Helper()
	require.Error(t, err, "an IdP assertion of a local administrator's email must not mint a session")
	require.Nil(t, session)
	require.Zero(t, w.sessions())
	require.Equal(t, ssoNoAccountMatchesText, err.Error(),
		"the browser must see the unknown-identity text, nothing that says an administrator holds the address")
	require.Empty(t, w.reload(id).ExternalID, "the administrator's account must stay unlinked")
	require.EqualValues(t, 1, w.userCount(), "the refusal must not fall through to auto-provisioning")
	require.Empty(t, w.events(ssoLinkedEventType))
	rows := w.events(ssoLinkAdminRefusedEventType)
	require.Len(t, rows, 1, "exactly one audit row records the refusal")
	require.NotNil(t, rows[0].Success)
	require.False(t, *rows[0].Success)
	require.NotNil(t, rows[0].UserID)
	require.Equal(t, id, *rows[0].UserID)
	require.Contains(t, rows[0].Description, "provider corp")
	require.Contains(t, rows[0].Description, fmt.Sprintf("user %d", id))
	require.NotContains(t, rows[0].Description, "jit-mint", "the row names neither the email nor the IdP subject")
}

// The report's case: a local global administrator (admin-bypass role assigned
// directly), MFA enabled, never signed in through SSO.
func TestSSOEmailLink_LocalGlobalAdminRefused(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		w.adminRoles()
		admin := w.localAccount(jitMintEmail, "")
		require.NoError(t, w.db.Create(&models.UserRole{UserID: admin.ID, RoleID: ssoAdminRoleID}).Error)
		isAdmin, err := w.c.targetHasGlobalAdminRole(t.Context(), admin.ID)
		require.NoError(t, err)
		require.True(t, isAdmin, "precondition: the local account is a global administrator")

		session, err := w.login()
		w.requireAdminLinkRefused(t, admin.ID, session, err)

		// A retry is refused the same way, with its own row.
		_, err = w.login()
		require.Error(t, err)
		require.Len(t, w.events(ssoLinkAdminRefusedEventType), 2)
		require.Empty(t, w.reload(admin.ID).ExternalID)
	})
}

// A global administrator through a group membership is refused like a direct one.
func TestSSOEmailLink_GroupInheritedAdminRefused(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		w.adminRoles()
		admin := w.localAccount(jitMintEmail, "")
		require.NoError(t, w.db.Create(&models.Group{ID: ssoAdminGroupID, Name: "admins", NameFolded: "admins"}).Error)
		require.NoError(t, w.db.Create(&models.GroupRole{GroupID: ssoAdminGroupID, RoleID: ssoAdminRoleID}).Error)
		require.NoError(t, w.db.Create(&models.UserGroup{UserID: admin.ID, GroupID: ssoAdminGroupID}).Error)

		session, err := w.login()
		w.requireAdminLinkRefused(t, admin.ID, session, err)
	})
}

// A role carrying roles.assign is escalation-tier for every IdP-driven grant
// refusal, so an account holding one is not claimed either.
func TestSSOEmailLink_RolesAssignHolderRefused(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		w.adminRoles()
		granter := w.localAccount(jitMintEmail, "")
		require.NoError(t, w.db.Create(&models.UserRole{UserID: granter.ID, RoleID: ssoGranterRoleID}).Error)

		session, err := w.login()
		w.requireAdminLinkRefused(t, granter.ID, session, err)
	})
}

// The administrator's address stored in another case (the IdP asserts the
// folded form) is refused too: the lookup is by the folded address.
func TestSSOEmailLink_CaseVariantOfAdminEmailRefused(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		w.adminRoles()
		admin := w.localAccount("JIT-Mint@X.IO", "")
		require.NoError(t, w.db.Create(&models.UserRole{UserID: admin.ID, RoleID: ssoAdminRoleID}).Error)

		session, err := w.login()
		w.requireAdminLinkRefused(t, admin.ID, session, err)
	})
}

// Negative: a local account with only an ordinary role is still linked by its
// verified email, with one auth.sso_linked row and no refusal row.
func TestSSOEmailLink_NonAdminStillLinks(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		w.adminRoles()
		local := w.localAccount(jitMintEmail, "")
		require.NoError(t, w.db.Create(&models.UserRole{UserID: local.ID, RoleID: 2}).Error) // "eng"

		session, err := w.login()
		require.NoError(t, err)
		require.NotNil(t, session)
		require.Equal(t, local.ID, session.UserID)
		require.Equal(t, ssoExternalID("corp", jitMintSubject), w.reload(local.ID).ExternalID)
		require.Len(t, w.events(ssoLinkedEventType), 1)
		require.Empty(t, w.events(ssoLinkAdminRefusedEventType))
		require.EqualValues(t, 1, w.userCount())
	})
}

// Negative: an administrator an earlier login already linked (external id of
// this provider and subject) still signs in through SSO.
func TestSSOEmailLink_AlreadyLinkedAdminStillSignsIn(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		w.adminRoles()
		admin := w.localAccount(jitMintEmail, ssoExternalID("corp", jitMintSubject))
		require.NoError(t, w.db.Create(&models.UserRole{UserID: admin.ID, RoleID: ssoAdminRoleID}).Error)

		session, err := w.login()
		require.NoError(t, err)
		require.NotNil(t, session)
		require.Equal(t, admin.ID, session.UserID)
		require.Empty(t, w.events(ssoLinkAdminRefusedEventType))
		require.Empty(t, w.events(ssoLinkedEventType), "an already-linked identity writes no link row")
	})
}

// Fail closed: when the role lookup fails, the email claim is refused and the
// login does not fall through to auto-provisioning.
func TestSSOEmailLink_RoleLookupFailureFailsClosed(t *testing.T) {
	w := newJITMintWorld(t)
	local := &models.User{Username: "local", UsernameFolded: "local", Email: jitMintEmail, EmailFolded: jitMintEmail,
		DisplayName: "Local", IsActive: true, AccountState: "active"}
	require.NoError(t, w.db.Create(local).Error)
	w.fs.Arm(&faultstorage.FaultSpec{
		Method: "GetUserRoleIDsAt", NthCall: 1, Kind: faultstorage.KindError,
		Err: errors.New("injected: role lookup failed"),
	})

	session, err := w.acs()
	require.Error(t, err)
	require.Nil(t, session)
	require.Zero(t, w.sessions())
	require.NotContains(t, err.Error(), "jit-mint")
	var u models.User
	require.NoError(t, w.db.First(&u, local.ID).Error)
	require.Empty(t, u.ExternalID, "nothing is linked when the admin check cannot be decided")
	var n int64
	require.NoError(t, w.db.Model(&models.User{}).Count(&n).Error)
	require.EqualValues(t, 1, n, "no JIT account for the same address")
}
