package core

// INFOSEC-SSO-BINDING-1: F1, F2 and F6 of FABLE-INFOSEC-SSO-1 asserted by their
// observable effect only (session, error text, account count, stored e-mail).
// Everything here exists in the tree before the fix, so its red run there is
// behavioural, not a compile error; sso_subject_binding_test.go asserts the
// owner columns and the audit rows on top, and uses the helpers below.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

// Spelled out so this file compiles against the tree before the fix and its red
// run is behavioural.
const (
	bindRefusedEventType  = "auth.sso_bound_elsewhere_refused"
	bindUnlinkedEventType = "auth.sso_unlinked"
	bindSCIMExternalID    = "00u-scim-1"
	bindPartnerSubject    = "partner|someone-else"
)

// bindACS runs one SAML ACS through the named provider with a fresh RelayState.
func bindACS(t *testing.T, w *ssoRowsWorld, provider string) (*models.Session, error) {
	t.Helper()
	w.jitMintWorld.login++
	relay := fmt.Sprintf("bind-relay-%d", w.jitMintWorld.login)
	require.NoError(t, w.db.Create(&models.SSOLoginState{
		State: relay, Nonce: "req-1", Provider: provider, ReturnTo: "/home",
		ExpiresAt: time.Now().Add(time.Minute), CreatedAt: time.Now(),
	}).Error)
	req := httptest.NewRequest(http.MethodPost, "/auth/saml/"+provider+"/acs", nil)
	session, _, _, err := w.c.CompleteSAML(context.Background(), provider, req, relay, "ua", jitMintIP)
	return session, err
}

// bindAddPartner adds a second trusted SAML provider "partner" with
// auto-provisioning on, asserting jitMintEmail for its own subject: a refusal
// that fell through to JIT would show as a new account.
func bindAddPartner(w *ssoRowsWorld) {
	w.c.ssoProviders["partner"] = &SSOProvider{
		Name: "partner", Type: "saml",
		SAML:               &stubSAML{info: &ports.SAMLAssertion{Subject: bindPartnerSubject, Email: jitMintEmail, Name: "Other"}},
		TrustAssertedEmail: true, AutoProvision: true, DefaultRole: "system_viewer",
	}
}

func (w *ssoRowsWorld) scimAccount() *models.User {
	w.t.Helper()
	u := &models.User{Username: "scimuser", UsernameFolded: "scimuser", Email: jitMintEmail, EmailFolded: jitMintEmail,
		DisplayName: "SCIM user", IsActive: true, AccountState: "active", ExternalID: bindSCIMExternalID}
	require.NoError(w.t, w.db.Create(u).Error)
	require.True(w.t, scimOwned(u))
	return u
}

// bindOIDC runs one OIDC callback for subject sub asserting email; verified nil
// omits the email_verified claim (as several enterprise IdPs do).
func bindOIDC(t *testing.T, w *ssoRowsWorld, sub, email string, verified *bool) (*models.Session, error) {
	t.Helper()
	w.jitMintWorld.login++
	state, nonce := fmt.Sprintf("bind-state-%d", w.jitMintWorld.login), fmt.Sprintf("bind-nonce-%d", w.jitMintWorld.login)
	claims := jwt.MapClaims{
		"iss": "https://idp.test", "aud": "client-1", "sub": sub,
		"email": email, "nonce": nonce, "name": sub,
		"exp": time.Now().Add(time.Hour).Unix(),
	}
	if verified != nil {
		claims["email_verified"] = *verified
	}
	idToken := signToken(t, w.key, "kid-1", claims)
	ts := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(rw, `{"access_token":"at","token_type":"Bearer","id_token":%q}`, idToken)
	}))
	defer ts.Close()
	w.p.OAuth.Endpoint.TokenURL = ts.URL
	require.NoError(t, w.db.Create(&models.SSOLoginState{
		State: state, Nonce: nonce, Provider: "corp", ReturnTo: "/home",
		ExpiresAt: time.Now().Add(time.Minute), CreatedAt: time.Now(),
	}).Error)
	session, _, _, err := w.c.CompleteSSO(context.Background(), "corp", "code", state, "ua", jitMintIP)
	return session, err
}

// bindEmailIndex adds the production partial unique index on the folded e-mail
// (the AutoMigrated test world lacks it; DDL of the schema-epoch snapshot), so a
// squatted address blocks its owner the way it does in production.
func bindEmailIndex(t *testing.T, w *ssoRowsWorld) {
	t.Helper()
	require.NoError(t, w.db.Exec("CREATE UNIQUE INDEX uniq_users_email_folded_active ON users (email_folded) WHERE deleted_at IS NULL AND email <> ''").Error)
}

// requireRefusedAsUnknown asserts the refusal as the browser and the database
// see it: no session, the unknown-identity text, no new account.
func requireRefusedAsUnknown(t *testing.T, w *ssoRowsWorld, users int64, session *models.Session, err error) {
	t.Helper()
	require.Error(t, err, "an identity other than the account's SSO owner must not sign in")
	require.Nil(t, session)
	require.Equal(t, ssoNoAccountMatchesText, err.Error())
	require.Equal(t, users, w.userCount(), "the refusal must not fall through to auto-provisioning")
}

// F1: after the first provider binds a SCIM-provisioned account, a second
// trusted provider asserting the same verified e-mail does not enter it.
func TestSSOBindingBehaviour_F1_SCIMAccountNotEnteredByOtherProvider(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		u := w.scimAccount()
		s1, err := w.login()
		require.NoError(t, err)
		require.Equal(t, u.ID, s1.UserID)

		bindAddPartner(w)
		sessions := w.sessions()
		s2, err := bindACS(t, w, "partner")
		requireRefusedAsUnknown(t, w, 1, s2, err)
		require.Equal(t, sessions, w.sessions())
	})
}

// F2: an account bound to one subject of corp is not entered by another subject
// of corp asserting the same verified e-mail.
func TestSSOBindingBehaviour_F2_OtherSubjectOfSameProviderNotAdmitted(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		u := &models.User{Username: "first", UsernameFolded: "first", Email: jitMintEmail, EmailFolded: jitMintEmail,
			DisplayName: "First owner", IsActive: true, AccountState: "active", ExternalID: ssoExternalID("corp", "corp|first-owner")}
		require.NoError(t, w.db.Create(u).Error)

		session, err := w.login() // subject jitMintSubject, same verified e-mail
		requireRefusedAsUnknown(t, w, 1, session, err)
		require.Zero(t, w.sessions())
		require.Equal(t, ssoExternalID("corp", "corp|first-owner"), w.reload(u.ID).ExternalID)
	})
}

// F6, OIDC: a token without email_verified JIT-creates an account with no
// e-mail of record, and the address's owner later gets their own account.
func TestSSOBindingBehaviour_F6_UnverifiedJITEmailNotStored_OIDC(t *testing.T) {
	w := newSSORowsWorld(t, sqlitetest.OpenWithConfig(t, "bindbehd7oidc_", &gorm.Config{}), true)
	w.p.GroupSync = false
	bindEmailIndex(t, w)

	s1, err := bindOIDC(t, w, "corp|squatter", "owner@x.io", nil)
	require.NoError(t, err)
	require.Empty(t, w.reload(s1.UserID).Email, "an unverified address is not the JIT account's e-mail of record")

	yes := true
	s2, err := bindOIDC(t, w, "corp|real-owner", "owner@x.io", &yes)
	require.NoError(t, err, "the address's owner must be able to sign in")
	require.NotEqual(t, s1.UserID, s2.UserID)
	require.Equal(t, "owner@x.io", w.reload(s2.UserID).Email)
}

// F6, SAML: a provider that does not trust asserted e-mail JIT-creates an
// account with no e-mail of record.
func TestSSOBindingBehaviour_F6_UnverifiedJITEmailNotStored_SAML(t *testing.T) {
	w := newSSORowsWorld(t, sqlitetest.OpenWithConfig(t, "bindbehd7saml_", &gorm.Config{}), false)
	w.p.GroupSync = false
	w.p.TrustAssertedEmail = false

	s, err := w.login()
	require.NoError(t, err)
	require.Empty(t, w.reload(s.UserID).Email)
}
