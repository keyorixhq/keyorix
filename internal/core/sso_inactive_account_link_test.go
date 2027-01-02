package core

// sso_inactive_account_link_test.go — SSO-SUSPENDED-LINK-1. An SSO login whose
// verified email matches an account with no SSO owner that may not sign in
// (suspended, SCIM-deactivated, any other login-blocked state, or is_active
// false) must not bind the identity to that account, and must be refused with
// the exact text an unknown identity gets: the person at the IdP must not learn
// that an inactive account holds the address.
//
// RED on main: resolveSSOUser bound the identity (auth.sso_linked, the owner
// columns written) and the caller then refused with "account suspended", which
// the callback answers with the generic internal-error text, distinct from the
// unknown-identity text.
//
// Both login paths are driven end to end with the real store (ssoRowsWorld):
// SAML (CompleteSAML) and OIDC (CompleteSSO) on SQLite, SAML on PostgreSQL when
// KEYORIX_TEST_PG_DSN is set. The effect is read back from the tables.

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// Spelled out so this file compiles against the tree before the fix and its red
// run is behavioural.
const (
	ssoLoginRefusedEventType = "auth.sso_login_refused"
	ssoRefusedNotActive      = "account_not_active"
)

// unknownIdentityText is what the browser gets for an identity that matches no
// account on a provider without auto-provisioning, read from the code rather
// than copied, so the comparison below is byte for byte against the live text.
func (w *ssoRowsWorld) unknownIdentityText(t *testing.T) string {
	t.Helper()
	require.Zero(t, w.userCount(), "precondition: no account holds the address yet")
	w.p.AutoProvision = false
	defer func() { w.p.AutoProvision = true }()
	session, err := w.login()
	require.Error(t, err)
	require.Nil(t, session)
	return err.Error()
}

// requireInactiveLinkRefused asserts every effect of a refused email link of
// the inactive account before.
func (w *ssoRowsWorld) requireInactiveLinkRefused(t *testing.T, unknown string, before models.User, session *models.Session, err error) {
	t.Helper()
	require.Error(t, err, "an inactive account must not get a session")
	require.Nil(t, session)
	require.Zero(t, w.sessions())
	require.Equal(t, unknown, err.Error(),
		"the refusal must be byte-identical to the unknown-identity text")
	require.Equal(t, ssoNoAccountMatchesText, err.Error())
	after := w.reload(before.ID)
	require.Equal(t, before.ExternalID, after.ExternalID, "no binding may be written to an inactive account")
	require.Equal(t, before.SSOProvider, after.SSOProvider)
	require.Equal(t, before.SSOSubject, after.SSOSubject)
	require.Equal(t, before.IsActive, after.IsActive)
	require.Equal(t, before.AccountState, after.AccountState)
	require.EqualValues(t, 1, w.userCount(), "the refusal must not fall through to auto-provisioning")
	require.Empty(t, w.events(ssoLinkedEventType), "no auth.sso_linked row for a refused link")
	rows := w.events(ssoLoginRefusedEventType)
	require.Len(t, rows, 1, "exactly one audit row records the refused attempt")
	require.NotNil(t, rows[0].Success)
	require.False(t, *rows[0].Success)
	require.NotNil(t, rows[0].UserID)
	require.Equal(t, before.ID, *rows[0].UserID)
	require.Contains(t, rows[0].Description, ssoRefusedNotActive)
	require.Contains(t, rows[0].Description, "provider corp")
	require.Contains(t, rows[0].Description, fmt.Sprintf("user %d", before.ID))
	require.NotContains(t, rows[0].Description, "jit-mint", "the row names neither the email nor the IdP subject")
	require.NotContains(t, err.Error(), ssoRefusedNotActive, "the audit reason must not reach the browser")
}

func TestSSOEmailLink_InactiveAccountRefusedAsUnknown(t *testing.T) {
	cases := []struct {
		name string
		// make creates the never-linked account and makes it inactive through the
		// path an operator uses.
		make func(t *testing.T, w *ssoRowsWorld) *models.User
	}{
		{"suspended", func(t *testing.T, w *ssoRowsWorld) *models.User {
			u := w.localAccount(jitMintEmail, "")
			require.NoError(t, w.c.SuspendUser(t.Context(), 0, u.ID))
			return u
		}},
		{"scim_deactivated", func(t *testing.T, w *ssoRowsWorld) *models.User {
			w.c.SetSCIMOffboardingProviders([]string{"corp"})
			u := w.scimAccount()
			inactive := false
			_, err := w.c.UpdateSCIMUser(t.Context(), 0, u.ID, nil, nil, &inactive)
			require.NoError(t, err)
			return u
		}},
		{"login_blocked_state", func(t *testing.T, w *ssoRowsWorld) *models.User {
			u := w.localAccount(jitMintEmail, "")
			require.NoError(t, w.db.Model(&models.User{}).Where("id = ?", u.ID).Update("account_state", AccountDeprovisioned).Error)
			return u
		}},
		{"is_active_false", func(t *testing.T, w *ssoRowsWorld) *models.User {
			u := w.localAccount(jitMintEmail, "")
			require.NoError(t, w.db.Model(&models.User{}).Where("id = ?", u.ID).Update("is_active", false).Error)
			return u
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
				unknown := w.unknownIdentityText(t)
				u := tc.make(t, w)
				before := w.reload(u.ID)
				require.False(t, before.IsActive && !AccountLoginBlocked(before.ID, before.AccountState),
					"precondition: the account may not sign in")

				session, err := w.login()
				w.requireInactiveLinkRefused(t, unknown, before, session, err)

				// A retry is refused the same way, with its own row, and still binds nothing.
				_, err = w.login()
				require.Error(t, err)
				require.Equal(t, unknown, err.Error())
				require.Len(t, w.events(ssoLoginRefusedEventType), 2)
				require.Empty(t, w.events(ssoLinkedEventType))
				require.Equal(t, before.ExternalID, w.reload(u.ID).ExternalID)
			})
		})
	}
}

// A suspension that commits after resolveSSOUser read the account but before
// the bind writes must not leave the identity bound: the bind re-reads the row
// in its own transaction and refuses the same way.
func TestSSOEmailLink_SuspendedBetweenReadAndBindRefused(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		unknown := w.unknownIdentityText(t)
		u := w.localAccount(jitMintEmail, "")
		var fired atomic.Bool
		w.c.storage = hooked(w.c.storage, &storeHooks{
			GetUserByEmail: func(next storage.Storage, ctx context.Context, email string) (*models.User, error) {
				got, err := next.GetUserByEmail(ctx, email)
				if err == nil && got.ID == u.ID && fired.CompareAndSwap(false, true) {
					require.NoError(t, w.db.Model(&models.User{}).Where("id = ?", u.ID).Update("account_state", AccountSuspended).Error)
				}
				return got, err
			},
		})

		session, err := w.login()
		require.True(t, fired.Load(), "the suspension was never injected")
		before := w.reload(u.ID)
		require.Equal(t, AccountSuspended, before.AccountState)
		w.requireInactiveLinkRefused(t, unknown, before, session, err)
		require.Empty(t, before.ExternalID)
		require.Empty(t, before.SSOProvider)
	})
}

// An account this identity already owns keeps being refused once suspended. It
// keeps its own text ("account suspended", which the callback answers with the
// generic internal-error text): the caller already proved it is the account's
// SSO owner, so the text tells it nothing about someone else's account. No link
// row and no refused-link row: nothing was linked or refused as a link.
func TestSSOEmailLink_AlreadyLinkedSuspendedKeepsItsRefusal(t *testing.T) {
	ssoRowsBackends(t, func(t *testing.T, w *ssoRowsWorld) {
		u := w.localAccount(jitMintEmail, ssoExternalID("corp", jitMintSubject))
		require.NoError(t, w.c.SuspendUser(t.Context(), 0, u.ID))
		before := w.reload(u.ID)

		session, err := w.login()
		require.Error(t, err)
		require.Nil(t, session)
		require.Zero(t, w.sessions())
		require.Equal(t, "account suspended", err.Error())
		require.Equal(t, before.ExternalID, w.reload(u.ID).ExternalID)
		require.Empty(t, w.events(ssoLinkedEventType))
		require.Empty(t, w.events(ssoLoginRefusedEventType))
	})
}
