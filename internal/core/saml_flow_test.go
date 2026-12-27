package core

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// userNotFound mirrors the real storage "not found" error (wrapping the typed
// storage.ErrUserNotFound sentinel, #504) that resolveSSOUser treats as "no matching
// account" (rather than a hard error), so the mock matches the real path.
func userNotFound() error {
	return fmt.Errorf("%s: %w", i18n.T("ErrorUserNotFound", nil), storage.ErrUserNotFound)
}

// stubSAML is a SAMLAuthn whose ParseResponse returns a canned assertion — so the SAML
// login flow is tested without a live IdP or a signed response.
type stubSAML struct {
	redirect, requestID string
	info                *ports.SAMLAssertion
	parseErr            error

	gotRelayState string
	gotRequestIDs []string
}

func (s *stubSAML) AuthnRequest(relayState string) (string, string, error) {
	s.gotRelayState = relayState
	return s.redirect, s.requestID, nil
}

func (s *stubSAML) ParseResponse(_ *http.Request, ids []string) (*ports.SAMLAssertion, error) {
	s.gotRequestIDs = ids
	if s.parseErr != nil {
		return nil, s.parseErr
	}
	return s.info, nil
}

func (s *stubSAML) Metadata() ([]byte, error) { return []byte("<EntityDescriptor/>"), nil }

func samlTestCore(stub *stubSAML) (*KeyorixCore, *MockStorage) {
	store := new(MockStorage)
	p := &SSOProvider{Name: "corp", Type: "saml", SAML: stub, AutoProvision: true, DefaultRole: "system_viewer"}
	c := &KeyorixCore{storage: store, now: time.Now, ssoProviders: map[string]*SSOProvider{"corp": p}}
	return c, store
}

func TestBeginSAML(t *testing.T) {
	t.Parallel()
	stub := &stubSAML{redirect: "https://idp.example/sso?SAMLRequest=x", requestID: "req-1"}
	c, store := samlTestCore(stub)
	var stored *models.SSOLoginState
	store.On("CreateSSOLoginState", mock.Anything, mock.MatchedBy(func(s *models.SSOLoginState) bool {
		stored = s
		return true
	})).Return(nil)

	url, err := c.BeginSAML(context.Background(), "corp", "/home")
	require.NoError(t, err)
	assert.Equal(t, "https://idp.example/sso?SAMLRequest=x", url)
	require.NotNil(t, stored)
	assert.Equal(t, "corp", stored.Provider)
	assert.Equal(t, "req-1", stored.Nonce, "the AuthnRequest ID is stored for InResponseTo")
	assert.NotEmpty(t, stored.State)
	assert.Equal(t, stored.State, stub.gotRelayState, "RelayState is the login-state key")
}

func TestBeginSAML_UnknownProvider(t *testing.T) {
	t.Parallel()
	c, _ := samlTestCore(&stubSAML{})
	_, err := c.BeginSAML(context.Background(), "ghost", "")
	require.Error(t, err)
}

func TestCompleteSAML_ExistingUser(t *testing.T) {
	t.Parallel()
	stub := &stubSAML{info: &ports.SAMLAssertion{Subject: "corp|123", Email: "ada@x.io", Name: "Ada"}}
	c, store := samlTestCore(stub)
	store.On("ConsumeSSOLoginState", mock.Anything, "relay-1").Return(
		&models.SSOLoginState{Provider: "corp", Nonce: "req-1", ReturnTo: "/home", ExpiresAt: time.Now().Add(time.Minute)}, nil)
	store.On("GetUserByExternalID", mock.Anything, "sso:corp:corp|123").Return(&models.User{ID: 7, IsActive: true, AccountState: AccountActive}, nil)
	store.On("CreateSession", mock.Anything, mock.Anything).Return(&models.Session{ID: 1, UserID: 7, SessionToken: "tok"}, nil)
	store.On("UpdateLastLogin", mock.Anything, uint(7), mock.Anything).Return(nil)
	store.On("LogAuditEvent", mock.Anything, mock.Anything).Return(nil)

	req := httptest.NewRequest(http.MethodPost, "/auth/saml/corp/acs", nil)
	session, user, returnTo, err := c.CompleteSAML(context.Background(), "corp", req, "relay-1", "ua", "1.2.3.4")
	require.NoError(t, err)
	require.NotNil(t, user)
	assert.Equal(t, uint(7), user.ID)
	assert.Equal(t, "tok", session.SessionToken)
	assert.Equal(t, "/home", returnTo)
	assert.Equal(t, []string{"req-1"}, stub.gotRequestIDs, "InResponseTo is matched against the stored request ID")
}

func TestCompleteSAML_InvalidResponseRejected(t *testing.T) {
	t.Parallel()
	stub := &stubSAML{parseErr: errors.New("signature verification failed")}
	c, store := samlTestCore(stub)
	store.On("ConsumeSSOLoginState", mock.Anything, "relay-2").Return(
		&models.SSOLoginState{Provider: "corp", Nonce: "req-1", ExpiresAt: time.Now().Add(time.Minute)}, nil)

	_, _, _, err := c.CompleteSAML(context.Background(), "corp",
		httptest.NewRequest(http.MethodPost, "/", nil), "relay-2", "", "")
	require.ErrorContains(t, err, "signature verification failed")
}

func TestCompleteSAML_NoSubjectOrEmail(t *testing.T) {
	t.Parallel()
	stub := &stubSAML{info: &ports.SAMLAssertion{}}
	c, store := samlTestCore(stub)
	store.On("ConsumeSSOLoginState", mock.Anything, "relay-3").Return(
		&models.SSOLoginState{Provider: "corp", Nonce: "req-1", ExpiresAt: time.Now().Add(time.Minute)}, nil)

	_, _, _, err := c.CompleteSAML(context.Background(), "corp",
		httptest.NewRequest(http.MethodPost, "/", nil), "relay-3", "", "")
	require.ErrorContains(t, err, "no subject or email")
}

func TestCompleteSAML_NoAccountNoProvision(t *testing.T) {
	t.Parallel()
	stub := &stubSAML{info: &ports.SAMLAssertion{Subject: "corp|999", Email: "noone@x.io"}}
	store := new(MockStorage)
	// AutoProvision off → an unmatched identity is refused.
	p := &SSOProvider{Name: "corp", Type: "saml", SAML: stub, AutoProvision: false}
	c := &KeyorixCore{storage: store, now: time.Now, ssoProviders: map[string]*SSOProvider{"corp": p}}
	store.On("ConsumeSSOLoginState", mock.Anything, "relay-4").Return(
		&models.SSOLoginState{Provider: "corp", Nonce: "req-1", ExpiresAt: time.Now().Add(time.Minute)}, nil)
	store.On("GetUserByExternalID", mock.Anything, "sso:corp:corp|999").Return((*models.User)(nil), userNotFound())
	store.On("GetUserByEmail", mock.Anything, "noone@x.io").Return((*models.User)(nil), userNotFound())

	_, _, _, err := c.CompleteSAML(context.Background(), "corp",
		httptest.NewRequest(http.MethodPost, "/", nil), "relay-4", "", "")
	require.ErrorContains(t, err, "no Keyorix account")
}

// TestCompleteSAML_NativeAdminTakeoverRejectedByDefault pins #89: SAML has no
// per-assertion equivalent of OIDC's email_verified claim — the assertion being
// IdP-signed only proves the IdP sent it, not that the IdP verified the user OWNS
// that address. CompleteSAML previously passed emailVerified=true unconditionally,
// so a self-service/low-trust SAML IdP could hijack an EXISTING native (password-
// based) admin account merely by asserting its email. Without the provider opting
// in via TrustAssertedEmail (off by default), the email fallback must not even
// query for a match — the login is refused outright (AutoProvision off here).
func TestCompleteSAML_NativeAdminTakeoverRejectedByDefault(t *testing.T) {
	t.Parallel()
	stub := &stubSAML{info: &ports.SAMLAssertion{Subject: "corp|evil", Email: "admin@company.com", Name: "Mallory"}}
	store := new(MockStorage)
	p := &SSOProvider{Name: "corp", Type: "saml", SAML: stub, AutoProvision: false}
	require.False(t, p.TrustAssertedEmail, "precondition: opt-in is off by default")
	c := &KeyorixCore{storage: store, now: time.Now, ssoProviders: map[string]*SSOProvider{"corp": p}}
	store.On("ConsumeSSOLoginState", mock.Anything, "relay-5").Return(
		&models.SSOLoginState{Provider: "corp", Nonce: "req-1", ExpiresAt: time.Now().Add(time.Minute)}, nil)
	store.On("GetUserByExternalID", mock.Anything, "sso:corp:corp|evil").Return((*models.User)(nil), userNotFound())

	session, user, _, err := c.CompleteSAML(context.Background(), "corp",
		httptest.NewRequest(http.MethodPost, "/auth/saml/corp/acs", nil), "relay-5", "ua", "1.2.3.4")
	require.Error(t, err)
	assert.ErrorContains(t, err, "no Keyorix account")
	assert.Nil(t, session)
	assert.Nil(t, user)
	// The native admin's email must never even be looked up.
	store.AssertNotCalled(t, "GetUserByEmail", mock.Anything, mock.Anything)
	store.AssertNotCalled(t, "CreateSession", mock.Anything, mock.Anything)
}

// TestCompleteSAML_CrossProviderEmailTakeoverRejected pins the SAML provider-confusion
// fix: a validly-signed assertion from provider "corp" must NOT be able to take over an
// account already bound to a different SSO provider ("azure") merely by asserting its
// email — even with auto-provisioning enabled and TrustAssertedEmail on. The login must
// fail closed with the text of an unknown identity (INFOSEC-SSO-BINDING-1: the browser
// learns nothing about the account) and mint no session.
func TestCompleteSAML_CrossProviderEmailTakeoverRejected(t *testing.T) {
	t.Parallel()
	stub := &stubSAML{info: &ports.SAMLAssertion{Subject: "corp|evil", Email: "admin@x.io", Name: "Mallory"}}
	store := new(MockStorage)
	p := &SSOProvider{Name: "corp", Type: "saml", SAML: stub, AutoProvision: true, TrustAssertedEmail: true}
	c := &KeyorixCore{storage: store, now: time.Now, ssoProviders: map[string]*SSOProvider{"corp": p}}
	store.On("ConsumeSSOLoginState", mock.Anything, "relay-6").Return(
		&models.SSOLoginState{Provider: "corp", Nonce: "req-1", ExpiresAt: time.Now().Add(time.Minute)}, nil)
	// No account under corp's scoped id...
	store.On("GetUserByExternalID", mock.Anything, "sso:corp:corp|evil").Return((*models.User)(nil), userNotFound())
	// ...but the email belongs to an admin bound to provider "azure".
	store.On("GetUserByEmail", mock.Anything, "admin@x.io").
		Return(&models.User{ID: 1, Email: "admin@x.io", ExternalID: "sso:azure:admin-sub"}, nil)

	session, user, _, err := c.CompleteSAML(context.Background(), "corp",
		httptest.NewRequest(http.MethodPost, "/auth/saml/corp/acs", nil), "relay-6", "ua", "1.2.3.4")
	require.Error(t, err)
	require.ErrorIs(t, err, ErrSSOAccountBoundElsewhere)
	assert.Equal(t, SSOMsgNoAccountMatches, err.Error())
	assert.Nil(t, session)
	assert.Nil(t, user)
	// The takeover must never reach session creation, nor provision a duplicate.
	store.AssertNotCalled(t, "CreateSession", mock.Anything, mock.Anything)
	store.AssertNotCalled(t, "CreateUser", mock.Anything, mock.Anything)
}

// TestCompleteSAML_PasswordExpiredGateError covers the r123 expiry gate path:
// when an active user's password is expired and SetAccountState fails (storage
// error), CompleteSAML must return an error and mint no session.
func TestCompleteSAML_PasswordExpiredGateError(t *testing.T) {
	t.Parallel()
	stub := &stubSAML{info: &ports.SAMLAssertion{Subject: "corp|99", Email: "exp@x.io", Name: "Expired"}}
	c, store := samlTestCore(stub)
	c.passwordPolicy = PasswordPolicy{MaxAgeDays: 1}
	expiredUser := &models.User{ID: 99, IsActive: true, AccountState: "active", CreatedAt: time.Now().Add(-48 * time.Hour)}

	store.On("ConsumeSSOLoginState", mock.Anything, "relay-exp").Return(
		&models.SSOLoginState{Provider: "corp", Nonce: "req-1", ExpiresAt: time.Now().Add(time.Minute)}, nil)
	store.On("GetUserByExternalID", mock.Anything, "sso:corp:corp|99").Return(expiredUser, nil)
	store.On("SetAccountState", mock.Anything, uint(99), AccountPasswordResetRequired, mock.Anything).
		Return(errors.New("db unavailable"))

	req := httptest.NewRequest(http.MethodPost, "/auth/saml/corp/acs", nil)
	session, _, _, err := c.CompleteSAML(context.Background(), "corp", req, "relay-exp", "ua", "1.2.3.4")
	require.Error(t, err)
	assert.ErrorContains(t, err, "password expiry")
	assert.Nil(t, session)
	store.AssertNotCalled(t, "CreateSession", mock.Anything, mock.Anything)
}

// TestCompleteSAML_LockedAccountSkipsGroupRoleSync pins CORE-OIDC-04 for the SAML
// path (mirrors TestCompleteSSO_LockedAccountSkipsGroupRoleSync for OIDC): a
// currently brute-force-locked account must not have its native group
// memberships / mapped role grants reconciled from the SAML assertion — and no
// reconciliation audit written — when the login is about to be refused for that
// lock anyway. Before the fix, group/role sync ran BEFORE the loginLocked check
// in CompleteSAML too. The assertion here carries a group that WOULD be
// added/mapped if reconciliation ran.
func TestCompleteSAML_LockedAccountSkipsGroupRoleSync(t *testing.T) {
	t.Parallel()
	stub := &stubSAML{info: &ports.SAMLAssertion{
		Subject: "corp|66", Email: "locked@x.io", Name: "Locked",
		Groups: []string{"keyorix-admins"},
	}}
	c, store := samlTestCore(stub)
	c.loginLockout = LoginLockoutPolicy{
		Enabled: true, MaxAttempts: 5, Window: time.Hour,
		BaseCooldown: time.Minute, MaxCooldown: time.Hour,
	}
	c.ssoProviders["corp"].GroupSync = true
	c.ssoProviders["corp"].GroupRoleMap = map[string]string{"keyorix-admins": "system_admin"}

	lockedUntil := time.Now().Add(10 * time.Minute)
	lockedUser := &models.User{
		ID: 66, IsActive: true, AccountState: "active",
		LoginLockedUntil: &lockedUntil, LoginLockoutCount: 1,
	}
	store.On("ConsumeSSOLoginState", mock.Anything, "relay-locked").Return(
		&models.SSOLoginState{Provider: "corp", Nonce: "req-1", ExpiresAt: time.Now().Add(time.Minute)}, nil)
	store.On("GetUserByExternalID", mock.Anything, "sso:corp:corp|66").Return(lockedUser, nil)

	req := httptest.NewRequest(http.MethodPost, "/auth/saml/corp/acs", nil)
	session, _, _, err := c.CompleteSAML(context.Background(), "corp", req, "relay-locked", "ua", "1.2.3.4")
	require.Error(t, err)
	assert.ErrorContains(t, err, "temporarily locked")
	assert.Nil(t, session)

	store.AssertNotCalled(t, "ListGroups", mock.Anything)
	store.AssertNotCalled(t, "GetUserGroups", mock.Anything, mock.Anything)
	store.AssertNotCalled(t, "GetUserRoles", mock.Anything, mock.Anything)
	store.AssertNotCalled(t, "AddUserToGroup", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	store.AssertNotCalled(t, "AssignRole", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	store.AssertNotCalled(t, "LogAuditEvent", mock.Anything, mock.Anything)
	store.AssertNotCalled(t, "CreateSession", mock.Anything, mock.Anything)
	assert.Equal(t, 1, lockedUser.LoginLockoutCount)
	assert.NotNil(t, lockedUser.LoginLockedUntil)
}

// TestCompleteSAML_JITProvisionDoesNotReuseUnverifiedEmailMatch is the #89
// regression at the CompleteSAML (not just provisionSSOUser) level, for the
// AutoProvision=true path specifically: CompleteSAML previously passed a
// hardcoded emailVerified=true into provisionSSOUser regardless of the
// provider's own TrustAssertedEmail setting, so provisionSSOUser's internal
// race-guard re-resolution (reusing an existing account rather than
// duplicating) would treat the SAML-asserted email as verified and silently
// take over any account matching that email — reopening the exact
// account-takeover TestCompleteSAML_NativeAdminTakeoverRejectedByDefault
// pins for the AutoProvision=false path. With TrustAssertedEmail off (the
// default), GetUserByEmail must never even be consulted, and a login from an
// attacker asserting a victim's email must provision a FRESH account bound to
// the attacker's own subject, never touching (or returning) the victim's.
func TestCompleteSAML_JITProvisionDoesNotReuseUnverifiedEmailMatch(t *testing.T) {
	t.Parallel()
	stub := &stubSAML{info: &ports.SAMLAssertion{Subject: "corp|evil", Email: "victim@corp.com", Name: "Mallory"}}
	store := new(MockStorage)
	p := &SSOProvider{Name: "corp", Type: "saml", SAML: stub, AutoProvision: true, DefaultRole: "system_viewer"}
	require.False(t, p.TrustAssertedEmail, "precondition: opt-in is off by default")
	c := &KeyorixCore{storage: store, now: time.Now, ssoProviders: map[string]*SSOProvider{"corp": p}}
	store.On("ConsumeSSOLoginState", mock.Anything, "relay-8").Return(
		&models.SSOLoginState{Provider: "corp", Nonce: "req-1", ExpiresAt: time.Now().Add(time.Minute)}, nil)
	store.On("GetUserByExternalID", mock.Anything, "sso:corp:corp|evil").Return((*models.User)(nil), userNotFound())
	store.On("GetUserByUsername", mock.Anything, "victim").Return((*models.User)(nil), userNotFound())
	var created *models.User
	store.On("CreateUser", mock.Anything, mock.MatchedBy(func(u *models.User) bool { created = u; return true })).
		Return(&models.User{ID: 99, IsActive: true, AccountState: AccountActive}, nil)
	store.On("GetRoleByName", mock.Anything, "system_viewer").Return(&models.Role{ID: 3, Name: "system_viewer", AssignableScope: models.RoleAssignableGlobal}, nil)
	store.On("AssignRole", mock.Anything, uint(99), uint(3), mock.Anything).Return(nil)
	store.On("CreateSession", mock.Anything, mock.Anything).Return(&models.Session{ID: 1, UserID: 99, SessionToken: "tok"}, nil)
	store.On("UpdateLastLogin", mock.Anything, uint(99), mock.Anything).Return(nil)
	store.On("LogAuditEvent", mock.Anything, mock.Anything).Return(nil)

	session, user, _, err := c.CompleteSAML(context.Background(), "corp",
		httptest.NewRequest(http.MethodPost, "/auth/saml/corp/acs", nil), "relay-8", "ua", "1.2.3.4")
	require.NoError(t, err)
	require.NotNil(t, user)
	assert.Equal(t, uint(99), user.ID, "must be the fresh account, never the victim's")
	assert.Equal(t, "tok", session.SessionToken)
	require.NotNil(t, created)
	assert.Equal(t, "sso:corp:corp|evil", created.ExternalID, "fresh account bound to the asserting subject")
	store.AssertNotCalled(t, "GetUserByEmail", mock.Anything, mock.Anything, "an unverified email must never even be looked up")
	store.AssertNotCalled(t, "SetUserSSOOwnerIfMatches", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything) // the victim account must never be bound
	assert.Empty(t, created.Email, "D7: an untrusted asserted address is not the fresh account's e-mail of record")
}

// TestCompleteSAML_TrustAssertedEmailOptInLinksExistingAccount is the positive
// control: an operator who has decided to trust a specific SAML provider's
// asserted email can still opt in, and the existing (never-federated) account
// linking behavior works exactly as it does for a verified OIDC email.
func TestCompleteSAML_TrustAssertedEmailOptInLinksExistingAccount(t *testing.T) {
	t.Parallel()
	stub := &stubSAML{info: &ports.SAMLAssertion{Subject: "corp|123", Email: "ada@x.io", Name: "Ada"}}
	store := new(MockStorage)
	p := &SSOProvider{Name: "corp", Type: "saml", SAML: stub, AutoProvision: true, TrustAssertedEmail: true}
	c := &KeyorixCore{storage: store, now: time.Now, ssoProviders: map[string]*SSOProvider{"corp": p}}
	store.On("ConsumeSSOLoginState", mock.Anything, "relay-7").Return(
		&models.SSOLoginState{Provider: "corp", Nonce: "req-1", ExpiresAt: time.Now().Add(time.Minute)}, nil)
	store.On("GetUserByExternalID", mock.Anything, "sso:corp:corp|123").Return((*models.User)(nil), userNotFound())
	store.On("GetUserByEmail", mock.Anything, "ada@x.io").Return(&models.User{ID: 9, IsActive: true, AccountState: AccountActive, ExternalID: ""}, nil)
	// #2699: the first-federation bind is a column-scoped conditional write of the
	// SSO owner, followed by a re-read so the login gate below acts on the
	// committed row rather than the snapshot GetUserByEmail returned.
	// The account holds no role, so the administrator-tier refusal of the email
	// claim (refuseSSOEmailLinkOfAdmin) lets the claim proceed.
	store.On("GetUserRoleIDsAt", mock.Anything, uint(9), mock.Anything).Return([]uint{}, nil).Once()
	store.On("GetUserGroupRoleIDsAt", mock.Anything, uint(9), mock.Anything).Return([]uint{}, nil).Once()
	store.On("SetUserSSOOwnerIfMatches", mock.Anything, uint(9), storage.SSOOwnerBinding{},
		storage.SSOOwnerBinding{Provider: "corp", Subject: "corp|123", ExternalID: "sso:corp:corp|123"}, mock.Anything).Return(true, nil)
	store.On("GetUser", mock.Anything, uint(9)).Return(&models.User{ID: 9, IsActive: true, AccountState: AccountActive,
		ExternalID: "sso:corp:corp|123", SSOProvider: "corp", SSOSubject: "corp|123"}, nil)
	store.On("CreateSession", mock.Anything, mock.Anything).Return(&models.Session{ID: 1, UserID: 9, SessionToken: "tok"}, nil)
	store.On("UpdateLastLogin", mock.Anything, uint(9), mock.Anything).Return(nil)
	store.On("LogAuditEvent", mock.Anything, mock.Anything).Return(nil)

	session, user, _, err := c.CompleteSAML(context.Background(), "corp",
		httptest.NewRequest(http.MethodPost, "/auth/saml/corp/acs", nil), "relay-7", "ua", "1.2.3.4")
	require.NoError(t, err)
	require.NotNil(t, user)
	assert.Equal(t, uint(9), user.ID)
	assert.Equal(t, "tok", session.SessionToken)
}
