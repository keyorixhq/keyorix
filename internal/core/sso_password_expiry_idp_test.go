// sso_password_expiry_idp_test.go: an SSO or SAML login of an account whose
// credential lives at the IdP (a SCIM account with a bare externalId, a JIT
// account in the "sso:" scheme) must not be moved to password_reset_required by
// the password max_age_days gate (#5325). Its stored password is a random,
// discarded one, so the change-password-only session the gate leads to could
// never be cleared. A local account's password login is still gated.
package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

// samlLogin runs one CompleteSAML round on a stub SAML provider "corp" that
// asserts sub and email (TrustAssertedEmail, so an existing account is matched by
// email and an unknown one is JIT-provisioned).
func (h *scimSSOHarness) samlLogin(sub, email, ip string) (*models.Session, *models.User, error) {
	h.t.Helper()
	ctx := context.Background()
	p, ok := h.c.ssoProviders["corp"]
	if !ok {
		p = &SSOProvider{Name: "corp", Type: "saml", SAML: &stubSAML{}, AutoProvision: true, TrustAssertedEmail: true, DefaultRole: "system_viewer"}
		h.c.ssoProviders["corp"] = p
	}
	p.SAML.(*stubSAML).info = &ports.SAMLAssertion{Subject: sub, Email: email, Name: sub}
	relay := "relay-" + sub + "-" + time.Now().Format(time.RFC3339Nano)
	require.NoError(h.t, h.c.storage.CreateSSOLoginState(ctx, &models.SSOLoginState{
		State: relay, Nonce: "req-1", Provider: "corp", ReturnTo: "/",
		ExpiresAt: time.Now().Add(time.Minute), CreatedAt: time.Now(),
	}))
	req := httptest.NewRequest(http.MethodPost, "/auth/saml/corp/acs", nil)
	session, user, _, err := h.c.CompleteSAML(ctx, "corp", req, relay, "ua", ip)
	return session, user, err
}

// expirePassword backdates the account's password_changed_at past max_age_days,
// keeping its hash.
func expirePassword(t *testing.T, c *KeyorixCore, id uint) {
	t.Helper()
	u, err := c.storage.GetUser(context.Background(), id)
	require.NoError(t, err)
	require.NoError(t, c.storage.SetPasswordHash(context.Background(), id, u.PasswordHash, time.Now().Add(-400*24*time.Hour)))
	require.True(t, c.PasswordExpired(mustGetUser(t, c, id)), "premise: the password is past max_age_days")
}

func mustGetUser(t *testing.T, c *KeyorixCore, id uint) *models.User {
	t.Helper()
	u, err := c.storage.GetUser(context.Background(), id)
	require.NoError(t, err)
	return u
}

func TestIdPLogin_PasswordExpiryDoesNotGateIdPCredentialedAccounts(t *testing.T) {
	c := newPreFixOrderingCore(t)
	seedDefaultCatalog(t, c)
	c.passwordPolicy = PasswordPolicy{MaxAgeDays: 90}
	ctx := context.Background()
	h := newSCIMSSOHarness(t, c)
	h.p.AutoProvision = true
	h.p.DefaultRole = "system_viewer"

	t.Run("OIDC login of a SCIM account", func(t *testing.T) {
		u, err := c.ProvisionSCIMUser(ctx, 0, "scim-exp", "Scim", "scim-exp@x.io", "ext-scim-exp", true)
		require.NoError(t, err)
		_, _, err = h.login("okta|scim-exp", "scim-exp@x.io") // first login: pending_first_login -> active
		require.NoError(t, err)
		require.Equal(t, AccountActive, accountStateOf(t, c, u.ID))
		expirePassword(t, c, u.ID)

		session, user, err := h.login("okta|scim-exp", "scim-exp@x.io")
		require.NoError(t, err)
		require.NotNil(t, session)
		require.Equal(t, AccountActive, user.AccountState, "the returned user must not drive a restricted session")
		require.Equal(t, AccountActive, accountStateOf(t, c, u.ID),
			"a SCIM account has no local password to expire; its SSO login must not set password_reset_required")
	})

	t.Run("OIDC login of a JIT account", func(t *testing.T) {
		_, user, err := h.login("okta|jit-exp", "jit-exp@x.io")
		require.NoError(t, err)
		require.Equal(t, ssoExternalID("okta", "okta|jit-exp"), user.ExternalID, "premise: JIT-provisioned")
		expirePassword(t, c, user.ID)

		session, user, err := h.login("okta|jit-exp", "jit-exp@x.io")
		require.NoError(t, err)
		require.NotNil(t, session)
		require.Equal(t, AccountActive, user.AccountState)
		require.Equal(t, AccountActive, accountStateOf(t, c, user.ID),
			"a JIT account has no local password to expire; its SSO login must not set password_reset_required")
	})

	t.Run("SAML login of a SCIM account", func(t *testing.T) {
		u, err := c.ProvisionSCIMUser(ctx, 0, "scim-saml-exp", "Scim", "scim-saml-exp@x.io", "ext-scim-saml-exp", true)
		require.NoError(t, err)
		_, _, err = h.samlLogin("corp|scim-saml-exp", "scim-saml-exp@x.io", "203.0.113.9")
		require.NoError(t, err)
		require.Equal(t, AccountActive, accountStateOf(t, c, u.ID))
		expirePassword(t, c, u.ID)

		session, _, err := h.samlLogin("corp|scim-saml-exp", "scim-saml-exp@x.io", "203.0.113.9")
		require.NoError(t, err)
		require.NotNil(t, session)
		require.Equal(t, AccountActive, accountStateOf(t, c, u.ID))
	})

	t.Run("SAML login of a JIT account", func(t *testing.T) {
		_, user, err := h.samlLogin("corp|jit-saml-exp", "jit-saml-exp@x.io", "203.0.113.9")
		require.NoError(t, err)
		require.Equal(t, ssoExternalID("corp", "corp|jit-saml-exp"), user.ExternalID, "premise: JIT-provisioned")
		expirePassword(t, c, user.ID)

		session, _, err := h.samlLogin("corp|jit-saml-exp", "jit-saml-exp@x.io", "203.0.113.9")
		require.NoError(t, err)
		require.NotNil(t, session)
		require.Equal(t, AccountActive, accountStateOf(t, c, user.ID))
	})

	// Over-exemption guard: the exemption is the IdP login's, not the account's.
	t.Run("local account's password login is still gated", func(t *testing.T) {
		const pw = "Tr1ckyHorseStaple-9!Zq"
		u, err := c.CreateUser(ctx, &CreateUserRequest{Username: "local-exp", Email: "local-exp@x.io", Password: pw, DisplayName: "Local"})
		require.NoError(t, err)
		require.Empty(t, mustGetUser(t, c, u.ID).ExternalID, "premise: a local account")
		expirePassword(t, c, u.ID)

		_, _, err = c.Login(ctx, &LoginRequest{Username: "local-exp", Password: pw, UserAgent: "ua", IPAddress: "1.2.3.4"})
		require.NoError(t, err)
		require.Equal(t, AccountPasswordResetRequired, accountStateOf(t, c, u.ID),
			"an expired local password must still move the account to password_reset_required")
	})

	t.Run("SCIM account given a local password is still gated on its password login", func(t *testing.T) {
		const pw = "An0therHorseStaple-7!Qz"
		u, err := c.ProvisionSCIMUser(ctx, 0, "scim-local", "Scim", "scim-local@x.io", "ext-scim-local", true)
		require.NoError(t, err)
		require.NoError(t, c.storage.SetAccountState(ctx, u.ID, AccountActive, time.Now()))
		hash, err := bcrypt.GenerateFromPassword([]byte(pw), PasswordHashCost())
		require.NoError(t, err)
		require.NoError(t, c.storage.SetPasswordHash(ctx, u.ID, string(hash), time.Now().Add(-400*24*time.Hour)))

		_, _, err = c.Login(ctx, &LoginRequest{Username: u.Username, Password: pw, UserAgent: "ua", IPAddress: "1.2.3.4"})
		require.NoError(t, err)
		require.Equal(t, AccountPasswordResetRequired, accountStateOf(t, c, u.ID),
			"the exemption belongs to the IdP login, not to the account: a local password login still meets the gate")
	})
}
