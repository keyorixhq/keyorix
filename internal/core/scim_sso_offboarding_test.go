package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// JIT-OFFB-SCIM-ADOPT-1 (sso.providers[].scim_offboarding): with the key on, SCIM may
// deactivate or delete an sso: account of that provider and nothing else. The tests
// below use seedSSOClaimedFixture (provider "corp": alice an SSO-claimed native admin,
// bob an SSO-claimed non-admin; root a second native admin; carol SCIM-created).

// TestSCIMOffboarding_KeyOnStillRefusesEveryOtherChange: an email rewrite, a
// displayName edit, a PATCH that carries only externalId or userName (the handler
// ignores both, so core sees no field), a reactivation, a deactivation that names a
// different email, and group membership all stay refused, and the row is untouched.
func TestSCIMOffboarding_KeyOnStillRefusesEveryOtherChange(t *testing.T) {
	t.Parallel()
	for _, id := range []uint{ssoClaimedAdminID, ssoClaimedUserID} {
		c, db := newSCIMGuardCore(t)
		c.SetSCIMOffboardingProviders([]string{"corp"})
		ctx := context.Background()
		seedSSOClaimedFixture(t, db)
		before := loadUser(t, db, id)

		off, on := false, true
		newEmail, newName := "rewritten@evil.test", "Mallory"
		for name, call := range map[string]func() error{
			"email rewrite":                       func() error { _, err := c.UpdateSCIMUser(ctx, 9, id, nil, &newEmail, nil); return err },
			"displayName edit":                    func() error { _, err := c.UpdateSCIMUser(ctx, 9, id, &newName, nil, nil); return err },
			"externalId/userName only (no field)": func() error { _, err := c.UpdateSCIMUser(ctx, 9, id, nil, nil, nil); return err },
			"reactivation":                        func() error { _, err := c.UpdateSCIMUser(ctx, 9, id, nil, nil, &on); return err },
			"deactivation with another email":     func() error { _, err := c.UpdateSCIMUser(ctx, 9, id, nil, &newEmail, &off); return err },
		} {
			require.ErrorIs(t, call(), ErrNotSCIMManaged, "user %d: %s", id, name)
		}
		_, err := c.ProvisionSCIMGroup(ctx, 9, "Eng", []uint{id})
		require.ErrorIs(t, err, ErrSCIMMemberNotManaged, "group membership stays SCIM-owned only")

		after := loadUser(t, db, id)
		require.Equal(t, before.Email, after.Email)
		require.Equal(t, before.DisplayName, after.DisplayName)
		require.Equal(t, before.ExternalID, after.ExternalID)
		require.True(t, after.IsActive)
		require.Equal(t, AccountActive, after.AccountState)
	}
}

// TestSCIMOffboarding_PUTDeactivationWritesNoAttribute: a PUT carries the whole
// resource. active=false with the stored email (any case) and another displayName
// deactivates the account and writes neither attribute. The local password an SSO
// claim leaves on a native account stops working too (threat model SCIM-7).
func TestSCIMOffboarding_PUTDeactivationWritesNoAttribute(t *testing.T) {
	t.Parallel()
	c, db := newSCIMGuardCore(t)
	c.SetSCIMOffboardingProviders([]string{"corp"})
	ctx := context.Background()
	seedSSOClaimedFixture(t, db)
	hash, err := bcrypt.GenerateFromPassword([]byte("Kept#Passw0rd!"), bcrypt.MinCost)
	require.NoError(t, err)
	require.NoError(t, db.Model(&models.User{}).Where("id = ?", ssoClaimedUserID).Update("password_hash", string(hash)).Error)
	// JIT-OFFB-LOCAL-LOGIN-1: a non-admin sso: account never signs in locally, before or after.
	// The refusal must be the SSO-managed one: an unknown user, a wrong password or a
	// storage failure would also be an error, so the account is first shown to exist,
	// be active and carry the right password.
	requireSSOLocalLoginRefused := func(wantActive bool, msg string) {
		t.Helper()
		u := loadUser(t, db, ssoClaimedUserID)
		require.Equal(t, "bob", u.Username, "the account exists, so this is not an unknown-user failure")
		require.Equal(t, wantActive, u.IsActive)
		require.NoError(t, bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte("Kept#Passw0rd!")), "the password is the right one")
		_, verr := c.VerifyPasswordCredentials(ctx, "bob", "Kept#Passw0rd!")
		require.ErrorIs(t, verr, ErrLocalLoginSSOManaged, msg)
		require.NotErrorIs(t, verr, ErrLoginNotEvaluated, msg)
	}
	requireSSOLocalLoginRefused(true, "the kept local password does not sign in an sso: account")
	before := loadUser(t, db, ssoClaimedUserID)

	off, sameEmail, otherName := false, "BOB@x.io", "Robert"
	_, err = c.UpdateSCIMUser(ctx, 9, ssoClaimedUserID, &otherName, &sameEmail, &off)
	require.NoError(t, err)
	requireSSOLocalLoginRefused(false, "the kept local password still does not sign in")
	after := loadUser(t, db, ssoClaimedUserID)
	require.False(t, after.IsActive)
	require.Equal(t, AccountDeprovisioned, after.AccountState)
	require.Equal(t, before.Email, after.Email)
	require.Equal(t, before.DisplayName, after.DisplayName)
	require.Equal(t, before.ExternalID, after.ExternalID)

	var ev models.AuditEvent
	require.NoError(t, db.Where("event_type = ?", EventSCIMUserUpdated).Last(&ev).Error)
	require.Contains(t, ev.Description, "sso provider corp, scim_offboarding", "the audit row names the provider")
}

// TestSCIMOffboarding_OnlyTheOptedInProvider: the key is per provider. With only
// "other" opted in, corp's sso: accounts stay refused and invisible.
func TestSCIMOffboarding_OnlyTheOptedInProvider(t *testing.T) {
	t.Parallel()
	c, db := newSCIMGuardCore(t)
	c.SetSCIMOffboardingProviders([]string{"other", "co", "corp:x"})
	ctx := context.Background()
	seedSSOClaimedFixture(t, db)

	off := false
	_, err := c.UpdateSCIMUser(ctx, 9, ssoClaimedUserID, nil, nil, &off)
	require.ErrorIs(t, err, ErrNotSCIMManaged)
	require.ErrorIs(t, c.DeprovisionSCIMUser(ctx, 9, ssoClaimedUserID), ErrNotSCIMManaged)
	_, err = c.GetSCIMUser(ctx, ssoClaimedUserID)
	require.ErrorIs(t, err, ErrNotSCIMManaged)
	require.True(t, loadUser(t, db, ssoClaimedUserID).IsActive)
}

// TestSCIMOffboarding_LastAdminGuardHolds: with the key on, neither a deactivation
// nor a DELETE may take the install's last administrator when that is an sso: account.
func TestSCIMOffboarding_LastAdminGuardHolds(t *testing.T) {
	t.Parallel()
	c, db := newSCIMGuardCore(t)
	c.SetSCIMOffboardingProviders([]string{"corp"})
	ctx := context.Background()
	require.NoError(t, db.Create(&models.User{ID: 2, Username: "alice", UsernameFolded: "alice", Email: "alice@x.io",
		EmailFolded: "alice@x.io", IsActive: true, AccountState: AccountActive, ExternalID: ssoExternalID("corp", "sub-alice")}).Error)
	require.NoError(t, db.Create(&models.Role{ID: 10, Name: "admin", BypassesPermissionChecks: true}).Error)
	require.NoError(t, db.Create(&models.UserRole{UserID: 2, RoleID: 10}).Error)

	off := false
	_, err := c.UpdateSCIMUser(ctx, 9, 2, nil, nil, &off)
	require.ErrorIs(t, err, ErrLastAdminDeactivation)
	require.ErrorIs(t, c.DeprovisionSCIMUser(ctx, 9, 2), ErrLastAdminDeactivation)
	after := loadUser(t, db, 2)
	require.True(t, after.IsActive)
	require.Equal(t, AccountActive, after.AccountState)
	require.False(t, after.DeletedAt.Valid)
}
