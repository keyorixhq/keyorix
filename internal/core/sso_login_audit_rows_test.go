package core

// sso_login_audit_rows_test.go — AUDIT-FAILCLOSED-LOGIN-1 item 3 (#4718): an SSO
// login (SAML ACS, OIDC callback) commits its session with its auth.sso_login row,
// and a JIT-provisioned account commits with its auth.sso_jit_provisioned row. A row
// the audit log refuses rolls back what it records and the login is refused with
// ErrMutationAuditUnavailable (the callback's fragment carries the refusal's fixed
// sentence).
//
// Red on main: the session was minted and the account created first, and both rows
// were written afterwards through c.storage with the result discarded, so the outage
// leg delivered a session (and kept an unaudited account).

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

// newSAMLOutageWorld is newJITMintWorld over failAuditTxStorage instead of
// faultstorage, so one audit event type can be refused on every handle.
func newSAMLOutageWorld(t *testing.T) (*jitMintWorld, *auditOutage) {
	t.Helper()
	db := sqlitetest.OpenWithConfig(t, "ssoauditrows_", &gorm.Config{})
	require.NoError(t, db.AutoMigrate(models.AllTestModels()...))
	for _, r := range []models.Role{
		{ID: 1, Name: "system_viewer", NameFolded: "system_viewer", AssignableScope: models.RoleAssignableAny},
		{ID: 2, Name: "eng", NameFolded: "eng", AssignableScope: models.RoleAssignableAny},
	} {
		require.NoError(t, db.Create(&r).Error)
	}
	require.NoError(t, db.Create(&models.Group{ID: 10, Name: "engineers", NameFolded: "engineers"}).Error)
	o := &auditOutage{}
	p := &SSOProvider{
		Name: "corp", Type: "saml",
		SAML:          &stubSAML{info: &ports.SAMLAssertion{Subject: jitMintSubject, Email: jitMintEmail, Name: "Jit", Groups: []string{"engineers"}, GroupsPresent: true}},
		AutoProvision: true, TrustAssertedEmail: true, DefaultRole: "system_viewer",
		GroupSync: true, GroupRoleMap: map[string]string{"engineers": "eng"},
	}
	c := &KeyorixCore{storage: failAuditTxStorage(store.NewLocalStorage(db), o), now: time.Now, ssoProviders: map[string]*SSOProvider{"corp": p}}
	return &jitMintWorld{t: t, c: c, db: db}, o
}

func TestCompleteSAML_LoginRowRefused_NoSession(t *testing.T) {
	w, o := newSAMLOutageWorld(t)
	o.arm(EventSSOLogin)
	session, err := w.acs()
	require.Positive(t, o.fired(), "the ACS never appended %s", EventSSOLogin)
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "a SAML login whose auth.sso_login row was refused must not succeed")
	require.Nil(t, session)
	require.Zero(t, w.sessions(), "the session rolls back with its refused row")
	require.Empty(t, w.events(EventSSOLogin))
	// Class C (#2839): the account, provisioned and audited in its own transaction,
	// is kept and the next login reuses it.
	require.Len(t, w.users(), 1)
	require.Len(t, w.events(EventSSOJITProvision), 1)

	o.arm("")
	session, err = w.acs()
	require.NoError(t, err, "the retry logs in once the audit log accepts the row")
	require.NotNil(t, session)
	require.Len(t, w.events(EventSSOLogin), 1)
	require.Len(t, w.users(), 1, "the retry reuses the account")
}

func TestProvisionSSOUser_JITRowRefused_NoAccountAndNoSession(t *testing.T) {
	w, o := newSAMLOutageWorld(t)
	o.arm(EventSSOJITProvision)
	session, err := w.acs()
	require.Positive(t, o.fired(), "the ACS never appended %s", EventSSOJITProvision)
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "a JIT provision whose row was refused must not succeed")
	require.Nil(t, session)
	require.Empty(t, w.users(), "the account (and its global default-role grant) rolls back with its refused row")
	var roles int64
	require.NoError(t, w.db.Model(&models.UserRole{}).Count(&roles).Error)
	require.Zero(t, roles)
	require.Zero(t, w.sessions())

	o.arm("")
	session, err = w.acs()
	require.NoError(t, err, "the retry provisions the account once the audit log accepts the row")
	require.NotNil(t, session)
	require.Len(t, w.users(), 1)
	require.Len(t, w.events(EventSSOJITProvision), 1)
}

func TestCompleteSSO_LoginRowRefused_NoSession(t *testing.T) {
	t.Parallel()
	c, st, key, p := ssoTestCore(t)
	const nonce = "nonce-audit-refused"
	idToken := signToken(t, key, "kid-1", jwt.MapClaims{
		"iss": "https://idp.test", "aud": "client-1", "sub": "okta|79",
		"email": "refused@x.io", "email_verified": true, "nonce": nonce,
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":"at","token_type":"Bearer","id_token":%q}`, idToken)
	}))
	defer ts.Close()
	p.OAuth.Endpoint.TokenURL = ts.URL

	st.On("ConsumeSSOLoginState", mock.Anything, "state-refused").Return(
		&models.SSOLoginState{Provider: "okta", Nonce: nonce, ExpiresAt: time.Now().Add(time.Minute)}, nil)
	st.On("GetUserByExternalID", mock.Anything, "sso:okta:okta|79").Return(&models.User{ID: 79, IsActive: true, AccountState: "active"}, nil)
	st.On("CreateSession", mock.Anything, mock.AnythingOfType("*models.Session")).
		Return(&models.Session{ID: 1, UserID: 79, SessionToken: "sess-tok"}, nil)
	st.On("LogAuditEvent", mock.Anything, mock.MatchedBy(func(e *models.AuditEvent) bool { return e.EventType == EventSSOLogin })).
		Return(errors.New("fault-injected: auth.sso_login refused"))
	st.On("LogAuditEvent", mock.Anything, mock.Anything).Return(nil)
	st.On("UpdateLastLogin", mock.Anything, uint(79), mock.Anything).Return(nil)

	session, _, _, err := c.CompleteSSO(context.Background(), "okta", "auth-code", "state-refused", "ua", "1.2.3.4")
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "an OIDC login whose auth.sso_login row was refused must not succeed")
	require.Nil(t, session)
	st.AssertNotCalled(t, "UpdateLastLogin", mock.Anything, mock.Anything, mock.Anything)
}
