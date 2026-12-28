// webauthn_login_grant_needs_live_session_test.go — the login-time step-up grant of
// a passkey login is tied to the session just minted (ADR-135 D3,
// FABLE-INFOSEC-RACE-1 D-4 (a)): a force-logout that ends that session before the
// grant is written leaves no grant. Before, the grant was a bare best-effort insert
// after the session mint and survived it.
package core

import (
	"context"
	"testing"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// endSessionsBeforeGrantStorage ends every session of the grant's user right before
// the grant insert, on the storage the insert runs on, as if a force-logout had
// committed between the session mint and the grant; *ran counts the inserts it saw.
// With the fix the insert runs in a transaction whose session re-check fails, so the
// rollback restores the session as well: the evidence is the grant count, not the
// session row. On main the delete and the grant both commit.
func endSessionsBeforeGrantStorage(inner storage.Storage, ran *int) storage.Storage {
	return hooked(inner, &storeHooks{
		WrapTx: true, // the fixed insert runs on the transaction's Storage
		CreateMFAStepUpGrant: func(next storage.Storage, ctx context.Context, grant *models.MFAStepUpGrant) error {
			*ran++
			if err := next.DeleteSessionsForUserExcept(ctx, grant.UserID, 0); err != nil {
				return err
			}
			return next.CreateMFAStepUpGrant(ctx, grant)
		},
	})
}

func TestWebAuthnLogins_SessionEndedBeforeGrant_NoGrantLeft(t *testing.T) {
	cases := []struct {
		name   string
		finish func(t *testing.T, c *KeyorixCore, ran *int) (*models.Session, error)
	}{
		{"second-factor", func(t *testing.T, c *KeyorixCore, ran *int) (*models.Session, error) {
			ctx := context.Background()
			ch, err := c.CreateMFAChallenge(ctx, 1)
			require.NoError(t, err)
			parsed, challenge := specLoginAssertion(t)
			token, err := c.storeWebAuthnSession(ctx, 1, "login", &webauthn.SessionData{Challenge: challenge, UserID: specWebAuthnID(1)})
			require.NoError(t, err)
			c.storage = endSessionsBeforeGrantStorage(c.storage, ran)
			s, _, _, err := c.FinishWebAuthnLogin(ctx, ch, token, "test-agent", "203.0.113.5", parsed)
			return s, err
		}},
		{"passwordless", func(t *testing.T, c *KeyorixCore, ran *int) (*models.Session, error) {
			ctx := context.Background()
			parsed, challenge := specLoginAssertion(t)
			parsed.Response.UserHandle = specWebAuthnID(1)
			token, err := c.storeWebAuthnSession(ctx, 0, "passwordless", &webauthn.SessionData{Challenge: challenge})
			require.NoError(t, err)
			c.storage = endSessionsBeforeGrantStorage(c.storage, ran)
			s, _, _, err := c.FinishWebAuthnPasswordlessLogin(ctx, token, "test-agent", "203.0.113.5", parsed)
			return s, err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, db := newWebAuthnSpecTestCore(t)
			seedSpecCredential(t, c, db, 1)

			var ran int
			session, err := tc.finish(t, c, &ran)
			require.NoError(t, err, "the grant is best-effort: the login itself is answered as before")
			require.NotNil(t, session)
			require.Equal(t, 1, ran, "premise: the session was ended right before the grant insert")
			_, grants, _ := countLoginArtifacts(t, db)
			assert.Zero(t, grants, "a login-time step-up grant outlives the session it was minted with")
		})
	}
}

// TestWebAuthnLogins_LiveSession_GrantWritten is the positive control: with the
// session live the login-time grant is written as before.
func TestWebAuthnLogins_LiveSession_GrantWritten(t *testing.T) {
	t.Parallel()
	c, db := newWebAuthnSpecTestCore(t)
	seedSpecCredential(t, c, db, 1)
	ctx := context.Background()
	parsed, challenge := specLoginAssertion(t)
	parsed.Response.UserHandle = specWebAuthnID(1)
	token, err := c.storeWebAuthnSession(ctx, 0, "passwordless", &webauthn.SessionData{Challenge: challenge})
	require.NoError(t, err)

	_, _, _, err = c.FinishWebAuthnPasswordlessLogin(ctx, token, "test-agent", "203.0.113.5", parsed)
	require.NoError(t, err)
	sessions, grants, _ := countLoginArtifacts(t, db)
	assert.EqualValues(t, 1, sessions)
	assert.EqualValues(t, 1, grants)
}
