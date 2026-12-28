package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestJITOffboardingGap_PATSurvivesSCIMDeactivation pins the SCIM offboarding contract
// for an account the IdP JIT-provisioned through SSO (external_id `sso:<provider>:<sub>`;
// threat model SCIM-7; operator text in CONFIGURATION.md "Offboarding an SSO / JIT
// account" and docs/CONFIGURATION.md, section `sso.providers.scim_offboarding`).
//
// key_off (the default, unchanged since #3493): SCIM does not manage the account. A SCIM
// active=false (PUT/PATCH) or DELETE is refused as "not a SCIM-managed account", changes
// nothing, and the PAT keeps working until a Keyorix administrator acts. This is the
// documented gap, not a desirable behaviour.
//
// key_on (sso.providers[].scim_offboarding, JIT-OFFB-SCIM-ADOPT-1): the same
// active=false, or DELETE, deactivates the account and revokes the PAT in the same
// transaction, as for a SCIM-managed account.
//
// If this test fails, an offboarding design has changed the behaviour operators are
// told to rely on. Then the docs above, the SCIM-7 row and this test must change in the
// same PR; the test is rewritten to the new contract, not deleted.
func TestJITOffboardingGap_PATSurvivesSCIMDeactivation(t *testing.T) {
	t.Parallel()

	// jitLeaver creates the user by the real JIT path, gives it a PAT and checks the
	// IdP's SCIM connector can find it by its external id (FindSCIMUser).
	jitLeaver := func(t *testing.T, c *KeyorixCore, db *gorm.DB) (*models.User, string) {
		t.Helper()
		ctx := context.Background()
		require.NoError(t, db.Create(&models.Role{Name: ssoDefaultRole}).Error)
		p := &SSOProvider{Name: "okta", AutoProvision: true}
		jit, err := c.ensureSSOUser(ctx, p, nil, "okta|jit-leaver", "leaver@x.io", true, "Leaver", "")
		require.NoError(t, err)
		require.Equal(t, ssoExternalID("okta", "okta|jit-leaver"), jit.ExternalID)
		raw := patPrefix + "jit-offboarding-gap-pin-token"
		require.NoError(t, db.Create(&models.PersonalAccessToken{UserID: jit.ID, Name: "ci", TokenHash: sha256Hex(raw)}).Error)
		_, _, _, _, err = c.ValidatePATToken(ctx, raw)
		require.NoError(t, err, "precondition: the JIT user's PAT is valid")
		found, err := c.FindSCIMUser(ctx, jit.ExternalID, "")
		require.NoError(t, err)
		require.NotNil(t, found)
		require.Equal(t, jit.ID, found.ID)
		require.False(t, IsSCIMManaged(found), "an sso: account is not SCIM-managed")
		return found, raw
	}
	revokedPATs := func(t *testing.T, db *gorm.DB, uid uint) int64 {
		t.Helper()
		var n int64
		require.NoError(t, db.Model(&models.PersonalAccessToken{}).Where("user_id = ? AND revoked = ?", uid, true).Count(&n).Error)
		return n
	}

	t.Run("key_off", func(t *testing.T) {
		t.Parallel()
		c, db := newSCIMGuardCore(t)
		ctx := context.Background()
		found, raw := jitLeaver(t, c, db)
		require.False(t, c.SCIMVisible(found), "key off: SCIM cannot see the sso: account")

		off := false
		_, err := c.UpdateSCIMUser(ctx, 9, found.ID, nil, nil, &off)
		require.ErrorIs(t, err, ErrNotSCIMManaged, "the documented refusal for PUT/PATCH active=false")
		err = c.DeprovisionSCIMUser(ctx, 9, found.ID)
		require.ErrorIs(t, err, ErrNotSCIMManaged, "the documented refusal for DELETE")

		after := loadUser(t, db, found.ID)
		require.True(t, after.IsActive)
		require.Equal(t, AccountActive, after.AccountState)
		require.False(t, after.DeletedAt.Valid)
		_, _, _, _, err = c.ValidatePATToken(ctx, raw)
		require.NoError(t, err, "the PAT keeps working after the IdP disable: only a Keyorix admin action revokes it")
		require.Zero(t, revokedPATs(t, db, found.ID))
	})

	t.Run("key_on/deactivate", func(t *testing.T) {
		t.Parallel()
		c, db := newSCIMGuardCore(t)
		c.SetSCIMOffboardingProviders([]string{"okta"})
		ctx := context.Background()
		found, raw := jitLeaver(t, c, db)
		require.True(t, c.SCIMVisible(found), "key on: the IdP can find the id it deactivates")

		off := false
		_, err := c.UpdateSCIMUser(ctx, 9, found.ID, nil, nil, &off)
		require.NoError(t, err, "key on: SCIM active=false deactivates the sso: account")

		after := loadUser(t, db, found.ID)
		require.False(t, after.IsActive)
		require.Equal(t, AccountDeprovisioned, after.AccountState)
		require.Equal(t, found.ExternalID, after.ExternalID, "the binding is never rewritten")
		require.Equal(t, found.Email, after.Email)
		_, _, _, _, err = c.ValidatePATToken(ctx, raw)
		require.ErrorIs(t, err, ErrPATRevoked, "the PAT is revoked by the IdP disable")
		require.EqualValues(t, 1, revokedPATs(t, db, found.ID))

		// Reactivation stays an administrator action.
		on := true
		_, err = c.UpdateSCIMUser(ctx, 9, found.ID, nil, nil, &on)
		require.ErrorIs(t, err, ErrNotSCIMManaged, "key on: SCIM active=true is still refused")
		require.False(t, loadUser(t, db, found.ID).IsActive)
		// The administrator's way back (docs: keyorix user reactivate + user update --active true).
		require.NoError(t, c.ReactivateUser(ctx, 9, found.ID), "an administrator clears the deprovisioned state")
		on = true
		_, err = c.UpdateUser(ctx, &UpdateUserRequest{ID: found.ID, ActorID: 9, IsActive: &on})
		require.NoError(t, err, "an administrator sets the account active")
		back := loadUser(t, db, found.ID)
		require.True(t, back.IsActive && back.AccountState == AccountActive, "reactivated: is_active=%v state=%s", back.IsActive, back.AccountState)
		_, _, _, _, err = c.ValidatePATToken(ctx, raw)
		require.ErrorIs(t, err, ErrPATRevoked, "reactivation does not hand the PAT back")
	})

	t.Run("key_on/delete", func(t *testing.T) {
		t.Parallel()
		c, db := newSCIMGuardCore(t)
		c.SetSCIMOffboardingProviders([]string{"okta"})
		ctx := context.Background()
		found, raw := jitLeaver(t, c, db)

		require.NoError(t, c.DeprovisionSCIMUser(ctx, 9, found.ID), "key on: SCIM DELETE deprovisions the sso: account")
		var after models.User
		require.NoError(t, db.Unscoped().First(&after, found.ID).Error)
		require.True(t, after.DeletedAt.Valid, "soft-deleted")
		require.False(t, after.IsActive)
		_, _, _, _, err := c.ValidatePATToken(ctx, raw)
		require.Error(t, err, "the PAT stops working after the IdP delete")
		require.EqualValues(t, 1, revokedPATs(t, db, found.ID))
	})
}
