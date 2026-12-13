package core

// sso_reconcile_audit_rows_test.go — FIX-AUDIT-OUTAGE-SSO-GRANTS-1 (G3, G4 of the
// ADR-112 audit sweep; F-SSO-1 of the AUTHN audit). Two IdP-driven widenings
// commit with their audit rows or not at all (ADR-112 Amendment 9 rule 1):
//
//   - G3: a group membership SSO reconciliation adds commits with its
//     group.member_added row. Red on main: reconcileSSOGroupAdditions wrote the
//     membership straight through c.storage.AddUserToGroup with no row at all, so
//     a refused row changed nothing and the membership (and the group's roles)
//     stayed although the login was refused.
//   - G4: binding an IdP identity to an existing, never-federated local account by
//     verified email commits with its auth.sso_linked row. Red on main: the claim
//     wrote no row in any audit state, so the healthy leg finds no row and the
//     outage leg finds the binding committed.
//
// Both login paths are driven end to end with the real store: SAML (CompleteSAML)
// on SQLite and, with KEYORIX_TEST_PG_DSN, PostgreSQL; OIDC (CompleteSSO) on SQLite.
// The effect is read back from the tables, not from the return value.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

const ssoRowsGroupID = 10

// ssoLinkedEventType is EventSSOLinked spelled out, so this file also compiles
// against the tree before the fix and its red run is behavioural.
const ssoLinkedEventType = "auth.sso_linked"

// ssoRowsWorld is newSAMLOutageWorld over a chosen database and login path: a
// JIT-provisioning provider "corp" with group sync ("engineers" -> group 10) and
// a mapped role, whose audit appends of one event type can be refused on every
// handle (failAuditTxStorage).
type ssoRowsWorld struct {
	*jitMintWorld
	o     *auditOutage
	oidc  bool
	p     *SSOProvider
	key   *rsa.PrivateKey
	login func() (*models.Session, error)
}

func newSSORowsWorld(t *testing.T, db *gorm.DB, oidc bool) *ssoRowsWorld {
	t.Helper()
	require.NoError(t, db.AutoMigrate(models.AllTestModels()...))
	for _, r := range []models.Role{
		{ID: 1, Name: "system_viewer", NameFolded: "system_viewer", AssignableScope: models.RoleAssignableAny},
		{ID: 2, Name: "eng", NameFolded: "eng", AssignableScope: models.RoleAssignableAny},
	} {
		require.NoError(t, db.Create(&r).Error)
	}
	require.NoError(t, db.Create(&models.Group{ID: ssoRowsGroupID, Name: "engineers", NameFolded: "engineers"}).Error)
	o := &auditOutage{}
	p := &SSOProvider{
		Name: "corp", Type: "saml",
		SAML:          &stubSAML{info: &ports.SAMLAssertion{Subject: jitMintSubject, Email: jitMintEmail, Name: "Jit", Groups: []string{"engineers"}, GroupsPresent: true}},
		AutoProvision: true, TrustAssertedEmail: true, DefaultRole: "system_viewer",
		GroupSync: true, GroupRoleMap: map[string]string{"engineers": "eng"},
	}
	c := &KeyorixCore{storage: failAuditTxStorage(store.NewLocalStorage(db), o), now: time.Now, ssoProviders: map[string]*SSOProvider{"corp": p}}
	w := &ssoRowsWorld{jitMintWorld: &jitMintWorld{t: t, c: c, db: db}, o: o, oidc: oidc, p: p}
	w.login = w.acs
	if oidc {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		p.Type, p.SAML = "oidc", nil
		p.Issuer, p.ClientID = "https://idp.test", "client-1"
		p.HTTPClient = &http.Client{}
		p.OAuth = &oauth2.Config{
			ClientID:    "client-1",
			Endpoint:    oauth2.Endpoint{AuthURL: "https://idp.test/authorize"},
			RedirectURL: "https://keyorix.test/auth/sso/corp/callback",
		}
		c.ssoJWKS = staticResolver{kid: "kid-1", key: &key.PublicKey}
		w.key = key
		w.login = w.oidcLogin
	}
	return w
}

// oidcLogin runs one OIDC callback with a fresh state, asserting the same
// identity and group the SAML stub asserts.
func (w *ssoRowsWorld) oidcLogin() (*models.Session, error) {
	w.t.Helper()
	w.jitMintWorld.login++
	state, nonce := fmt.Sprintf("state-%d", w.jitMintWorld.login), fmt.Sprintf("nonce-%d", w.jitMintWorld.login)
	idToken := signToken(w.t, w.key, "kid-1", jwt.MapClaims{
		"iss": "https://idp.test", "aud": "client-1", "sub": jitMintSubject,
		"email": jitMintEmail, "email_verified": true, "nonce": nonce, "name": "Jit",
		"groups": []string{"engineers"},
		"exp":    time.Now().Add(time.Hour).Unix(),
	})
	ts := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(rw, `{"access_token":"at","token_type":"Bearer","id_token":%q}`, idToken)
	}))
	defer ts.Close()
	w.p.OAuth.Endpoint.TokenURL = ts.URL
	require.NoError(w.t, w.db.Create(&models.SSOLoginState{
		State: state, Nonce: nonce, Provider: "corp", ReturnTo: "/home",
		ExpiresAt: time.Now().Add(time.Minute), CreatedAt: time.Now(),
	}).Error)
	session, _, _, err := w.c.CompleteSSO(context.Background(), "corp", "code", state, "ua", jitMintIP)
	return session, err
}

func (w *ssoRowsWorld) userByEmail() models.User {
	w.t.Helper()
	var u models.User
	require.NoError(w.t, w.db.Where("email = ?", jitMintEmail).First(&u).Error)
	return u
}

func (w *ssoRowsWorld) memberships(userID uint) int64 {
	w.t.Helper()
	var n int64
	require.NoError(w.t, w.db.Model(&models.UserGroup{}).Where("user_id = ? AND group_id = ?", userID, ssoRowsGroupID).Count(&n).Error)
	return n
}

// ssoRowsBackends runs fn for SAML on SQLite and PostgreSQL and for OIDC on SQLite.
func ssoRowsBackends(t *testing.T, fn func(t *testing.T, w *ssoRowsWorld)) {
	t.Run("saml_sqlite", func(t *testing.T) {
		fn(t, newSSORowsWorld(t, sqlitetest.OpenWithConfig(t, "ssorows_", &gorm.Config{}), false))
	})
	t.Run("oidc_sqlite", func(t *testing.T) {
		fn(t, newSSORowsWorld(t, sqlitetest.OpenWithConfig(t, "ssorowsoidc_", &gorm.Config{}), true))
	})
	t.Run("saml_postgres", func(t *testing.T) {
		fn(t, newSSORowsWorld(t, pgOpen(t, pgIsolatedSchemaDSN(t, pgTestDSN(t))), false))
	})
}

// G3: the IdP asserts a mapped group while the audit log refuses
// group.member_added. The login is refused with the audit-unavailable error and
// the user is in no new group afterwards; the retry adds it with exactly one row.
func TestSSOReconcile_GroupAddRowRefused_NoMembershipAndLoginRefused(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		w.o.arm(EventGroupMemberAdded)
		session, err := w.login()
		require.Positive(t, w.o.fired(), "the reconcile never appended %s", EventGroupMemberAdded)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrSSOReconcileIncomplete)
		require.ErrorIs(t, err, ErrMutationAuditUnavailable, "the callback must answer audit-unavailable, not a generic refusal")
		require.Nil(t, session)
		require.Zero(t, w.sessions())

		// The JIT account commits in its own audited transaction (class C).
		users := w.users()
		require.Len(t, users, 1)
		uid := users[0].ID
		require.Zero(t, w.memberships(uid), "a membership whose group.member_added row was refused must not be stored")
		require.Empty(t, w.events(EventGroupMemberAdded))
		refused := w.events(EventSSOReconcileRefused)
		require.Len(t, refused, 1)
		require.Contains(t, refused[0].Description, fmt.Sprintf("add group %d %q", ssoRowsGroupID, "engineers"))
		require.Contains(t, refused[0].Description, "+0/-0", "nothing was applied before the refusal")

		w.o.arm("")
		session, err = w.login()
		require.NoError(t, err, "the retry logs in once the audit log accepts the row")
		require.NotNil(t, session)
		require.EqualValues(t, 1, w.memberships(uid))
		added := w.events(EventGroupMemberAdded)
		require.Len(t, added, 1, "exactly one row for the one membership")
		require.NotNil(t, added[0].UserID)
		require.Equal(t, uid, *added[0].UserID, "the logging-in user is the row's actor")
	})
}

// G4 healthy: the first SSO login for the email of a never-federated local
// account links it with exactly one auth.sso_linked row, which names neither the
// email nor the IdP subject. A later login takes the external-id fast path and
// writes no second row.
func TestSSOLink_ByVerifiedEmail_WritesOneLinkedRow(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		local := &models.User{Username: "local-jit", UsernameFolded: "local-jit", Email: jitMintEmail, EmailFolded: jitMintEmail, DisplayName: "Local", IsActive: true, AccountState: "active"}
		require.NoError(t, w.db.Create(local).Error)

		session, err := w.login()
		require.NoError(t, err)
		require.NotNil(t, session)
		require.Equal(t, ssoExternalID("corp", jitMintSubject), w.userByEmail().ExternalID)
		linked := w.events(ssoLinkedEventType)
		require.Len(t, linked, 1)
		require.NotNil(t, linked[0].UserID)
		require.Equal(t, local.ID, *linked[0].UserID)
		require.True(t, linked[0].Success == nil || *linked[0].Success)
		for _, leak := range []string{jitMintEmail, strings.SplitN(jitMintEmail, "@", 2)[0], jitMintSubject} {
			require.NotContains(t, linked[0].Description, leak, "the link row must not carry the matched email or the subject")
		}
		require.Empty(t, w.events(EventSSOJITProvision), "the existing account is linked, not a new one provisioned")

		_, err = w.login()
		require.NoError(t, err)
		require.Len(t, w.events(ssoLinkedEventType), 1, "an already-linked identity is not linked again")
	})
}

// G4 outage: the audit log refuses auth.sso_linked. The login is refused with the
// audit-unavailable error, external_id stays empty, no account is provisioned in
// its place, and no session exists. The retry links it.
func TestSSOLink_RowRefused_ExternalIDStaysEmpty(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		local := &models.User{Username: "local-jit", UsernameFolded: "local-jit", Email: jitMintEmail, EmailFolded: jitMintEmail, DisplayName: "Local", IsActive: true, AccountState: "active"}
		require.NoError(t, w.db.Create(local).Error)

		w.o.arm(ssoLinkedEventType)
		session, err := w.login()
		require.Positive(t, w.o.fired(), "the link never appended %s", ssoLinkedEventType)
		require.ErrorIs(t, err, ErrMutationAuditUnavailable)
		require.Nil(t, session)
		require.Zero(t, w.sessions())
		require.Empty(t, w.userByEmail().ExternalID, "the binding rolls back with its refused row")
		require.Empty(t, w.users(), "no account carries the IdP identity")
		var n int64
		require.NoError(t, w.db.Model(&models.User{}).Count(&n).Error)
		require.EqualValues(t, 1, n, "the refusal must not fall through to JIT provisioning")
		require.Empty(t, w.events(ssoLinkedEventType))
		require.Zero(t, w.memberships(local.ID), "the login stopped before any reconcile")

		w.o.arm("")
		session, err = w.login()
		require.NoError(t, err)
		require.NotNil(t, session)
		require.Equal(t, ssoExternalID("corp", jitMintSubject), w.userByEmail().ExternalID)
		require.Len(t, w.events(ssoLinkedEventType), 1)
	})
}
