package core

// webauthn_register_reauth_audit_test.go — #5209. FinishWebAuthnRegistration
// re-authenticates the caller first, and requireReauth then writes
// mfa.reauth_verified fail closed (#4718). When that row does not persist, the
// registration is refused exactly like a wrong password: audited mfa.error,
// counted toward the lockout, and nothing of the registration has run (the
// WebAuthn session is consumed only after the re-auth), so no passkey exists
// and the same ceremony completes once the audit log is back.
//
// This is the outcome server/faultops' by-design rows for
// /api/v1/auth/webauthn/register/finish LogAuditEvent#1
// (oracle_a_by_design_entry_post_auth_webauthn_register_finish_reauth_audit*)
// accept; FuzzIOFaultOperations found it as a "partial commit" (#5209). Same
// shape as ActivateMFA's (#5087, mfa_activate_reauth_audit_test.go).

import (
	"context"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFinishWebAuthnRegistration_ReauthAuditOutage_RefusedLikeAWrongPassword(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db := newWebAuthnSpecTestCore(t)
	c.loginLockout = LoginLockoutPolicy{Enabled: true, MaxAttempts: 5, Window: time.Hour, BaseCooldown: 15 * time.Minute, MaxCooldown: time.Hour}
	o := &auditOutage{}
	c.storage = failAuditTxStorage(c.storage, o)

	parsed, challenge := specRegistrationAttestation(t)
	token, err := c.storeWebAuthnSession(ctx, 1, "register", &webauthn.SessionData{
		Challenge:  challenge,
		UserID:     specWebAuthnID(1),
		CredParams: []protocol.CredentialParameter{{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256}},
	})
	require.NoError(t, err)

	err = refused(t, o, "mfa.reauth_verified", func() error {
		cred, err := c.FinishWebAuthnRegistration(ctx, 1, token, "yubikey", webauthnTestPassword, parsed)
		assert.Nil(t, cred, "no passkey may be returned")
		return err
	})
	require.ErrorIs(t, err, ErrReauthRejected, "a re-auth that cannot be audited must not license the registration")

	_, wrongErr := c.FinishWebAuthnRegistration(ctx, 1, token, "yubikey", webauthnTestPassword+"-wrong", parsed)
	require.ErrorIs(t, wrongErr, ErrReauthRejected)
	assert.Equal(t, wrongErr.Error(), err.Error(), "answered byte-for-byte like a wrong password")
	assert.Equal(t, 2, failedLoginCount(t, db), "counted toward the lockout, like the wrong password")

	enabled, creds := webauthnState(t, c, db)
	assert.False(t, enabled, "WebAuthn must stay off")
	assert.Zero(t, creds, "no passkey may be stored")
	assert.Len(t, auditDescriptions(t, db, "mfa.error"), 1, "the refusal is audited apart from a wrong password")
	assert.Empty(t, auditDescriptions(t, db, "mfa.reauth_verified"))
	assert.Empty(t, auditDescriptions(t, db, "webauthn.registered"))

	// The audit log is back: the same session completes, because the refusal came
	// before ConsumeWebAuthnSession. The passkey and its webauthn.registered row
	// land together.
	cred, err := c.FinishWebAuthnRegistration(ctx, 1, token, "yubikey", webauthnTestPassword, parsed)
	require.NoError(t, err)
	require.NotNil(t, cred)
	enabled, creds = webauthnState(t, c, db)
	assert.True(t, enabled)
	assert.EqualValues(t, 1, creds)
	assert.Len(t, auditDescriptions(t, db, "webauthn.registered"), 1)
	assert.Zero(t, failedLoginCount(t, db), "a verified, audited re-auth clears the counter")
}
