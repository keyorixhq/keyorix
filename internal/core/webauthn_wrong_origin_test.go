// webauthn_wrong_origin_test.go — a WebAuthn ceremony whose clientDataJSON
// origin is not the relying party's configured origin must be refused, and the
// refusal must leave nothing behind: no credential, no session, no step-up
// grant (TEST-GUARDS-AUTHZ-1, from SESSION-FABLE-ADR-AUTHN-1 SMALL-AUTHN-HARDEN).
//
// The origin check is what ties an assertion to the site the user was on: a
// phishing page on another origin can relay a challenge but cannot get an
// authenticator to sign clientData that names the real origin.
//
// The W3C spec vectors (webauthn_spec_vectors_test.go) are validly signed for
// origin https://example.org and RPID example.org. Reconfiguring the relying
// party to keep the RPID (so the authenticatorData RPIDHash still matches) but
// accept only https://login.example.org makes the origin the single thing that
// is wrong: the signature, the challenge, the RPID hash and the credential are
// all genuine. Each refusal test is paired with a matching-origin control on the
// same fixture so a refusal cannot be a fixture problem.
//
// SQLite only: the neighbouring WebAuthn finish tests have no Postgres leg.
package core

import (
	"context"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/webauthnrp"
)

// wrongOriginRP is an RP whose RPID matches the vectors but whose only accepted
// origin is not the one the vectors' clientDataJSON names.
const wrongOriginRPOrigin = "https://login.example.org"

func newWebAuthnWrongOriginCore(t *testing.T) (*KeyorixCore, *gorm.DB) {
	t.Helper()
	c, db := newWebAuthnSpecTestCore(t)
	rp, err := webauthn.New(&webauthn.Config{
		RPID: "example.org", RPDisplayName: "Keyorix", RPOrigins: []string{wrongOriginRPOrigin},
	})
	require.NoError(t, err)
	c.SetWebAuthn(webauthnrp.Wrap(rp))
	return c, db
}

func wrongOriginCount(t *testing.T, db *gorm.DB, model any, query string, args ...any) int64 {
	t.Helper()
	var n int64
	q := db.Model(model)
	if query != "" {
		q = q.Where(query, args...)
	}
	require.NoError(t, q.Count(&n).Error)
	return n
}

func TestFinishWebAuthnRegistration_RefusesWrongOrigin(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	sessionData := func(challenge string) *webauthn.SessionData {
		return &webauthn.SessionData{
			Challenge:  challenge,
			UserID:     specWebAuthnID(1),
			CredParams: []protocol.CredentialParameter{{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256}},
		}
	}

	t.Run("wrong origin is refused and stores nothing", func(t *testing.T) {
		t.Parallel()
		c, db := newWebAuthnWrongOriginCore(t)
		parsed, challenge := specRegistrationAttestation(t)
		token, err := c.storeWebAuthnSession(ctx, 1, "register", sessionData(challenge))
		require.NoError(t, err)

		cred, err := c.FinishWebAuthnRegistration(ctx, 1, token, "yubikey", webauthnTestPassword, parsed)
		require.Error(t, err)
		assert.Nil(t, cred)
		assert.Contains(t, err.Error(), "failed to verify attestation")

		assert.Zero(t, wrongOriginCount(t, db, &models.WebAuthnCredential{}, ""), "no credential may be stored for a wrong-origin registration")
		var user models.User
		require.NoError(t, db.First(&user, 1).Error)
		assert.False(t, user.WebAuthnEnabled, "a refused registration must not enable WebAuthn")
		assert.Zero(t, wrongOriginCount(t, db, &models.AuditEvent{}, "event_type = ?", "webauthn.registered"), "a refused registration must not be audited as registered")
	})

	t.Run("control: the matching origin registers", func(t *testing.T) {
		t.Parallel()
		c, db := newWebAuthnSpecTestCore(t)
		parsed, challenge := specRegistrationAttestation(t)
		token, err := c.storeWebAuthnSession(ctx, 1, "register", sessionData(challenge))
		require.NoError(t, err)

		cred, err := c.FinishWebAuthnRegistration(ctx, 1, token, "yubikey", webauthnTestPassword, parsed)
		require.NoError(t, err)
		require.NotNil(t, cred)
		assert.Equal(t, int64(1), wrongOriginCount(t, db, &models.WebAuthnCredential{}, ""))
	})
}

func TestFinishWebAuthnLogin_RefusesWrongOrigin(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("second-factor assertion with a wrong origin mints nothing", func(t *testing.T) {
		t.Parallel()
		c, db := newWebAuthnWrongOriginCore(t)
		seedSpecCredential(t, c, db, 1)
		ch, err := c.CreateMFAChallenge(ctx, 1)
		require.NoError(t, err)
		parsed, challenge := specLoginAssertion(t)
		token, err := c.storeWebAuthnSession(ctx, 1, "login", &webauthn.SessionData{Challenge: challenge, UserID: specWebAuthnID(1)})
		require.NoError(t, err)

		session, user, identity, err := c.FinishWebAuthnLogin(ctx, ch, token, "test-agent", "203.0.113.5", parsed)
		require.Error(t, err)
		assert.Nil(t, session)
		assert.Nil(t, user)
		assert.Equal(t, UserIdentity{}, identity, "no identity may be resolved for a refused assertion")
		assert.Contains(t, err.Error(), "assertion verification failed")

		assert.Zero(t, wrongOriginCount(t, db, &models.Session{}, ""), "no session may be created for a wrong-origin assertion")
		assert.Zero(t, wrongOriginCount(t, db, &models.MFAStepUpGrant{}, ""), "no step-up grant may be minted")
		assert.Zero(t, wrongOriginCount(t, db, &models.AuditEvent{}, "event_type = ?", "webauthn.login_verified"), "the login must not be audited as verified")
		assert.Equal(t, int64(1), wrongOriginCount(t, db, &models.AuditEvent{}, "event_type = ?", "webauthn.failed"), "the refusal is audited as a failed assertion")
		var credRow models.WebAuthnCredential
		require.NoError(t, db.Where("user_id = ?", 1).First(&credRow).Error)
		assert.Nil(t, credRow.LastUsedAt, "a refused assertion must not touch the stored credential")
	})

	t.Run("passwordless assertion with a wrong origin mints nothing", func(t *testing.T) {
		t.Parallel()
		c, db := newWebAuthnWrongOriginCore(t)
		seedSpecCredential(t, c, db, 1)
		parsed, challenge := specLoginAssertion(t)
		parsed.Response.UserHandle = specWebAuthnID(1)
		token, err := c.storeWebAuthnSession(ctx, 0, "passwordless", &webauthn.SessionData{Challenge: challenge})
		require.NoError(t, err)

		session, user, identity, err := c.FinishWebAuthnPasswordlessLogin(ctx, token, "test-agent", "203.0.113.5", parsed)
		require.Error(t, err)
		assert.Nil(t, session)
		assert.Nil(t, user)
		assert.Equal(t, UserIdentity{}, identity, "no identity may be resolved for a refused assertion")

		assert.Zero(t, wrongOriginCount(t, db, &models.Session{}, ""), "no session may be created for a wrong-origin passwordless assertion")
		assert.Zero(t, wrongOriginCount(t, db, &models.MFAStepUpGrant{}, ""))
		assert.Zero(t, wrongOriginCount(t, db, &models.AuditEvent{}, "event_type = ?", "webauthn.passwordless_login"))
	})

	t.Run("control: the matching origin logs in on the same fixture", func(t *testing.T) {
		t.Parallel()
		c, db := newWebAuthnSpecTestCore(t)
		seedSpecCredential(t, c, db, 1)
		ch, err := c.CreateMFAChallenge(ctx, 1)
		require.NoError(t, err)
		parsed, challenge := specLoginAssertion(t)
		token, err := c.storeWebAuthnSession(ctx, 1, "login", &webauthn.SessionData{Challenge: challenge, UserID: specWebAuthnID(1)})
		require.NoError(t, err)

		session, _, _, err := c.FinishWebAuthnLogin(ctx, ch, token, "test-agent", "203.0.113.5", parsed)
		require.NoError(t, err)
		require.NotNil(t, session)
		assert.Equal(t, int64(1), wrongOriginCount(t, db, &models.Session{}, ""))
	})
}
