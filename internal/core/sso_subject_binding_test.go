package core

// sso_subject_binding_test.go — INFOSEC-SSO-BINDING-1, decision D1 of
// FABLE-INFOSEC-SSO-1: the SSO subject is the identity. An e-mail match binds an
// account that has no SSO owner (local or SCIM-provisioned) once; afterwards only
// the bound provider and subject enter it, until an administrator unlinks it.
//
// RED on main (the report's red tests, made permanent):
//   - F1: a SCIM-provisioned account (bare externalId) was never bound, so a
//     second provider asserting its verified e-mail signed in to it;
//   - F2: an account bound to one subject of a provider was entered by another
//     subject of the same provider asserting the same e-mail;
//   - F6: an id_token without email_verified JIT-created an account carrying the
//     asserted address, which then held the address against its real owner.
//
// Driven end to end with the real store (ssoRowsWorld): SAML (CompleteSAML) and
// OIDC (CompleteSSO) on SQLite, SAML on PostgreSQL when KEYORIX_TEST_PG_DSN is
// set. The effect is read back from the tables.

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

// The helpers (bindACS, bindOIDC, bindAddPartner, scimAccount, ...) live in
// sso_subject_binding_behaviour_test.go, which compiles against the tree before
// the fix.

// requireBoundElsewhereRefused asserts every effect of a login refused because
// account id is owned by another SSO identity: no session, the unknown-identity
// text, no JIT fallback, the owner unchanged and one failed row naming the
// account, the provider and the reason, never the e-mail or a subject.
func (w *ssoRowsWorld) requireBoundElsewhereRefused(t *testing.T, id uint, provider, reason string, before models.User, users int64, session *models.Session, err error) {
	t.Helper()
	require.Error(t, err, "an identity other than the account's SSO owner must not sign in")
	require.Nil(t, session)
	require.True(t, errors.Is(err, ErrSSOAccountBoundElsewhere), "cause: %v", err)
	require.Equal(t, ssoNoAccountMatchesText, err.Error(), "the browser learns nothing about the account")
	after := w.reload(id)
	require.Equal(t, before.SSOProvider, after.SSOProvider, "the owner must not change")
	require.Equal(t, before.SSOSubject, after.SSOSubject)
	require.Equal(t, before.ExternalID, after.ExternalID)
	require.Equal(t, users, w.userCount(), "the refusal must not fall through to auto-provisioning")
	rows := w.events(bindRefusedEventType)
	require.NotEmpty(t, rows)
	row := rows[len(rows)-1]
	require.NotNil(t, row.Success)
	require.False(t, *row.Success)
	require.NotNil(t, row.UserID)
	require.Equal(t, id, *row.UserID)
	require.Contains(t, row.Description, "provider "+provider)
	require.Contains(t, row.Description, fmt.Sprintf("user %d", id))
	require.Contains(t, row.Description, reason)
	require.NotContains(t, row.Description, "jit-mint", "the row names neither the e-mail nor a subject")
	require.NotContains(t, row.Description, "someone-else")
}

// F1: an account SCIM provisioned is bound to the first provider that signs it
// in by its verified e-mail, keeps its SCIM externalId, and a second provider
// asserting the same address is refused.
func TestSSOBinding_SCIMAccountBindsOnceAndRefusesOtherProvider(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		u := w.scimAccount()

		s1, err := w.login()
		require.NoError(t, err)
		require.Equal(t, u.ID, s1.UserID)
		bound := w.reload(u.ID)
		require.Equal(t, "corp", bound.SSOProvider, "the first federation records the owner")
		require.Equal(t, jitMintSubject, bound.SSOSubject)
		require.Equal(t, bindSCIMExternalID, bound.ExternalID, "the SCIM externalId stays: SCIM still manages the account")
		require.Len(t, w.events(ssoLinkedEventType), 1)

		// The owner signs in again, now by owner, without another link row.
		s2, err := w.login()
		require.NoError(t, err)
		require.Equal(t, u.ID, s2.UserID)
		require.Len(t, w.events(ssoLinkedEventType), 1)

		bindAddPartner(w)
		sessions := w.sessions()
		s3, err := bindACS(t, w, "partner")
		w.requireBoundElsewhereRefused(t, u.ID, "partner", "another SSO provider", bound, 1, s3, err)
		require.Equal(t, sessions, w.sessions())
	})
}

// F1, administrator-tier SCIM account: it is never bound by e-mail (the
// ADMIN-LINK rule now covers SCIM accounts), by the first provider or a second.
func TestSSOBinding_SCIMAdminAccountIsNotBoundByEmail(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		w.adminRoles()
		u := w.scimAccount()
		require.NoError(t, w.db.Create(&models.UserRole{UserID: u.ID, RoleID: ssoAdminRoleID}).Error)

		s1, err := w.login()
		require.Error(t, err)
		require.Nil(t, s1)
		require.True(t, errors.Is(err, ErrSSOEmailLinkAdminRefused), "cause: %v", err)
		bindAddPartner(w)
		s2, err := bindACS(t, w, "partner")
		require.Error(t, err)
		require.Nil(t, s2)

		after := w.reload(u.ID)
		require.Empty(t, after.SSOProvider)
		require.Empty(t, after.SSOSubject)
		require.Equal(t, bindSCIMExternalID, after.ExternalID)
		require.Zero(t, w.sessions())
		require.EqualValues(t, 1, w.userCount())
		require.Empty(t, w.events(ssoLinkedEventType))
		require.Len(t, w.events(ssoLinkAdminRefusedEventType), 2)
	})
}

// F2: an account bound to one subject of provider corp is not entered by
// another subject of corp asserting the same verified e-mail, whether its owner
// is recorded only in the legacy external_id or in the owner columns.
func TestSSOBinding_SameProviderOtherSubjectRefused(t *testing.T) {
	for _, columns := range []bool{false, true} {
		t.Run(fmt.Sprintf("columns=%v", columns), func(t *testing.T) {
			ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
				u := &models.User{Username: "first", UsernameFolded: "first", Email: jitMintEmail, EmailFolded: jitMintEmail,
					DisplayName: "First owner", IsActive: true, AccountState: "active", ExternalID: ssoExternalID("corp", "corp|first-owner")}
				if columns {
					u.SSOProvider, u.SSOSubject = "corp", "corp|first-owner"
				}
				require.NoError(t, w.db.Create(u).Error)
				before := w.reload(u.ID)

				session, err := w.login() // subject jitMintSubject, same verified e-mail
				w.requireBoundElsewhereRefused(t, u.ID, "corp", "another subject of this provider", before, 1, session, err)
				require.Zero(t, w.sessions())
				require.Empty(t, w.events(ssoLinkedEventType))
			})
		})
	}
}

// Negative: a bound account is entered by its owner even when the asserted
// e-mail no longer matches it (the owner, not the address, finds it).
func TestSSOBinding_BoundAccountSignsInByOwner(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		u := &models.User{Username: "owned", UsernameFolded: "owned", Email: "renamed@x.io", EmailFolded: "renamed@x.io",
			DisplayName: "Owned", IsActive: true, AccountState: "active", ExternalID: bindSCIMExternalID,
			SSOProvider: "corp", SSOSubject: jitMintSubject}
		require.NoError(t, w.db.Create(u).Error)

		session, err := w.login()
		require.NoError(t, err)
		require.Equal(t, u.ID, session.UserID)
		require.EqualValues(t, 1, w.userCount(), "found by owner: no JIT account for the asserted address")
		require.Empty(t, w.events(ssoLinkedEventType))
		require.Empty(t, w.events(bindRefusedEventType))
	})
}

// Unlink, then re-bind: after an administrator unlinks the account, the
// previous owner is no longer special, and the next verified e-mail match (here
// the second provider) binds it once.
func TestSSOBinding_UnlinkThenRebind(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		w.adminRoles()
		admin := &models.User{Username: "root", UsernameFolded: "root", Email: "root@x.io", EmailFolded: "root@x.io",
			DisplayName: "Root", IsActive: true, AccountState: "active"}
		require.NoError(t, w.db.Create(admin).Error)
		require.NoError(t, w.db.Create(&models.UserRole{UserID: admin.ID, RoleID: ssoAdminRoleID}).Error)
		u := w.scimAccount()

		_, err := w.login()
		require.NoError(t, err)
		bindAddPartner(w)
		_, err = bindACS(t, w, "partner")
		require.True(t, errors.Is(err, ErrSSOAccountBoundElsewhere), "precondition: bound to corp: %v", err)

		require.NoError(t, w.c.UnlinkUserSSO(context.Background(), admin.ID, u.ID))
		unlinked := w.reload(u.ID)
		require.Empty(t, unlinked.SSOProvider)
		require.Empty(t, unlinked.SSOSubject)
		require.Equal(t, bindSCIMExternalID, unlinked.ExternalID, "the SCIM externalId survives the unlink")
		rows := w.events(bindUnlinkedEventType)
		require.Len(t, rows, 1)
		require.NotNil(t, rows[0].UserID)
		require.Equal(t, admin.ID, *rows[0].UserID, "the administrator is the row's actor")
		require.Contains(t, rows[0].Description, "provider corp")
		require.Contains(t, rows[0].Description, fmt.Sprintf("user %d", u.ID))
		require.NotContains(t, rows[0].Description, "jit-mint")

		// A second unlink has nothing to remove.
		require.ErrorIs(t, w.c.UnlinkUserSSO(context.Background(), admin.ID, u.ID), ErrNoSSOIdentity)

		s, err := bindACS(t, w, "partner")
		require.NoError(t, err, "after the unlink the verified e-mail binds the account again")
		require.Equal(t, u.ID, s.UserID)
		rebound := w.reload(u.ID)
		require.Equal(t, "partner", rebound.SSOProvider)
		require.Equal(t, bindPartnerSubject, rebound.SSOSubject)
		require.Len(t, w.events(ssoLinkedEventType), 2)

		before := w.reload(u.ID)
		session, err := w.login()
		w.requireBoundElsewhereRefused(t, u.ID, "corp", "another SSO provider", before, 2, session, err)
	})
}

// Unlink of an account bound before the owner columns existed (owner only in
// the legacy sso: external_id) replaces that external_id with the unlinked
// marker: the account stays SSO-managed, it does not turn local.
func TestSSOBinding_UnlinkLegacyBinding(t *testing.T) {
	w := newSSORowsWorld(t, sqlitetest.OpenWithConfig(t, "bindlegacy_", &gorm.Config{}), false)
	w.adminRoles()
	admin := &models.User{Username: "root", UsernameFolded: "root", Email: "root@x.io", EmailFolded: "root@x.io",
		DisplayName: "Root", IsActive: true, AccountState: "active"}
	require.NoError(t, w.db.Create(admin).Error)
	require.NoError(t, w.db.Create(&models.UserRole{UserID: admin.ID, RoleID: ssoAdminRoleID}).Error)
	u := w.localAccount(jitMintEmail, ssoExternalID("corp", "corp|old-subject"))

	require.NoError(t, w.c.UnlinkUserSSO(context.Background(), admin.ID, u.ID))
	after := w.reload(u.ID)
	require.Equal(t, ssoUnlinkedExternalID(u.ID), after.ExternalID)
	require.Empty(t, after.SSOProvider)
	require.Len(t, w.events(bindUnlinkedEventType), 1)
	require.ErrorIs(t, w.c.UnlinkUserSSO(context.Background(), admin.ID, u.ID), ErrNoSSOIdentity)
}

// An administrator below the target's rank cannot unlink it.
func TestSSOBinding_UnlinkHonoursRankCeiling(t *testing.T) {
	w := newSSORowsWorld(t, sqlitetest.OpenWithConfig(t, "bindrank_", &gorm.Config{}), false)
	w.adminRoles()
	target := w.localAccount(jitMintEmail, ssoExternalID("corp", jitMintSubject))
	require.NoError(t, w.db.Create(&models.UserRole{UserID: target.ID, RoleID: ssoAdminRoleID}).Error)
	actor := &models.User{Username: "helpdesk", UsernameFolded: "helpdesk", Email: "hd@x.io", EmailFolded: "hd@x.io",
		DisplayName: "Helpdesk", IsActive: true, AccountState: "active"}
	require.NoError(t, w.db.Create(actor).Error)
	require.NoError(t, w.db.Create(&models.UserRole{UserID: actor.ID, RoleID: 2}).Error) // "eng"

	err := w.c.UnlinkUserSSO(context.Background(), actor.ID, target.ID)
	require.Error(t, err)
	require.Equal(t, ssoExternalID("corp", jitMintSubject), w.reload(target.ID).ExternalID)
	require.Empty(t, w.events(bindUnlinkedEventType))
}

// A subject-less SAML binding is entered by the same provider's subject-less
// assertions; the first assertion of that provider with a subject binds the
// subject once, after which a subject-less assertion is another identity.
func TestSSOBinding_SubjectlessSAMLBinding(t *testing.T) {
	w := newSSORowsWorld(t, sqlitetest.OpenWithConfig(t, "bindnosub_", &gorm.Config{}), false)
	w.p.GroupSync = false
	u := w.scimAccount()
	stub := w.p.SAML.(*stubSAML)
	stub.info = &ports.SAMLAssertion{Email: jitMintEmail, Name: "Jit"}

	s, err := w.login()
	require.NoError(t, err)
	require.Equal(t, u.ID, s.UserID)
	got := w.reload(u.ID)
	require.Equal(t, "corp", got.SSOProvider)
	require.Empty(t, got.SSOSubject)

	s, err = w.login()
	require.NoError(t, err, "the same provider's subject-less assertion enters a subject-less binding")
	require.Equal(t, u.ID, s.UserID)

	stub.info = &ports.SAMLAssertion{Subject: jitMintSubject, Email: jitMintEmail, Name: "Jit"}
	s, err = w.login()
	require.NoError(t, err)
	require.Equal(t, u.ID, s.UserID)
	require.Equal(t, jitMintSubject, w.reload(u.ID).SSOSubject, "the first subject is bound")
	require.Len(t, w.events(ssoLinkedEventType), 2)

	stub.info = &ports.SAMLAssertion{Email: jitMintEmail, Name: "Jit"}
	before := w.reload(u.ID)
	session, err := w.login()
	w.requireBoundElsewhereRefused(t, u.ID, "corp", "another subject of this provider", before, 1, session, err)
}

// F6 / D7: an id_token without email_verified JIT-creates an account with no
// e-mail of record, so the address's real owner (email_verified true) later gets
// their own account instead of being refused or signed in to the squatter's.
func TestSSOBinding_UnverifiedJITEmailIsNotStored_OIDC(t *testing.T) {
	w := newSSORowsWorld(t, sqlitetest.OpenWithConfig(t, "bindd7oidc_", &gorm.Config{}), true)
	w.p.GroupSync = false
	bindEmailIndex(t, w)
	require.False(t, w.p.IdPAdministersEmail, "precondition: the D7 setting is off by default")

	s1, err := bindOIDC(t, w, "corp|squatter", "owner@x.io", nil)
	require.NoError(t, err)
	squat := w.reload(s1.UserID)
	require.Empty(t, squat.Email, "an unverified address is not the JIT account's e-mail of record")
	require.Empty(t, squat.EmailFolded)
	require.Equal(t, "corp", squat.SSOProvider)
	require.Equal(t, "corp|squatter", squat.SSOSubject)

	yes := true
	s2, err := bindOIDC(t, w, "corp|real-owner", "owner@x.io", &yes)
	require.NoError(t, err, "the address's owner must be able to sign in")
	require.NotEqual(t, s1.UserID, s2.UserID, "the owner must not be signed in to the account the unverified subject created")
	require.Equal(t, "owner@x.io", w.reload(s2.UserID).Email)
}

// D7 on: the operator says this IdP administers its e-mail addresses, so a
// token without email_verified stores the address as before.
func TestSSOBinding_IdPAdministersEmailStoresUnverifiedJITEmail_OIDC(t *testing.T) {
	w := newSSORowsWorld(t, sqlitetest.OpenWithConfig(t, "bindd7on_", &gorm.Config{}), true)
	w.p.GroupSync = false
	w.p.IdPAdministersEmail = true

	s, err := bindOIDC(t, w, "corp|someone", "someone@x.io", nil)
	require.NoError(t, err)
	require.Equal(t, "someone@x.io", w.reload(s.UserID).Email)
}

// D7 for SAML: a provider that does not trust asserted e-mail treats the address
// as unverified, so the JIT account carries no e-mail unless the D7 setting is on.
func TestSSOBinding_UnverifiedJITEmailIsNotStored_SAML(t *testing.T) {
	for _, administers := range []bool{false, true} {
		t.Run(fmt.Sprintf("idp_administers_email=%v", administers), func(t *testing.T) {
			w := newSSORowsWorld(t, sqlitetest.OpenWithConfig(t, "bindd7saml_", &gorm.Config{}), false)
			w.p.GroupSync = false
			w.p.TrustAssertedEmail = false
			w.p.IdPAdministersEmail = administers

			s, err := w.login()
			require.NoError(t, err)
			got := w.reload(s.UserID)
			if administers {
				require.Equal(t, jitMintEmail, got.Email)
			} else {
				require.Empty(t, got.Email)
			}
			require.Equal(t, "corp", got.SSOProvider)
			require.Equal(t, jitMintSubject, got.SSOSubject)
		})
	}
}
