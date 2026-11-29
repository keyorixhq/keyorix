// webauthn_factor_change_purge_fail_closed_test.go — PURGE-TX-NOV-1 item 2 (R1.16
// class) red/green proof.
//
// FinishWebAuthnRegistration (first passkey) and DeleteWebAuthnCredential (last
// passkey) ended the account's sessions after their transaction committed, and a
// failed purge was only logged and audited: the factor change was reported as
// successful while a session minted under the old factor set stayed live. Neither
// removed the account's MFA step-up grants. Both purges now run inside the factor
// change's transaction, so a failed purge refuses the change with the retryable
// storage fault.
package core

import (
	"context"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// specRegister runs the spec-vector registration ceremony for user 1.
func specRegister(t *testing.T, c *KeyorixCore) (*models.WebAuthnCredential, error) {
	t.Helper()
	ctx := context.Background()
	parsed, challenge := specRegistrationAttestation(t)
	token, err := c.storeWebAuthnSession(ctx, 1, "register", &webauthn.SessionData{
		Challenge:  challenge,
		UserID:     specWebAuthnID(1),
		CredParams: []protocol.CredentialParameter{{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256}},
	})
	require.NoError(t, err)
	return c.FinishWebAuthnRegistration(ctx, 1, token, "yubikey", webauthnTestPassword, parsed)
}

func webauthnState(t *testing.T, c *KeyorixCore, db *gorm.DB) (enabled bool, creds int64) {
	t.Helper()
	u, err := c.storage.GetUser(context.Background(), 1)
	require.NoError(t, err)
	require.NoError(t, db.Model(&models.WebAuthnCredential{}).Where("user_id = ?", 1).Count(&creds).Error)
	return u.WebAuthnEnabled, creds
}

// passkeyReauthGrant is what a passkey re-assertion mints for a passkey-only
// account; DeleteWebAuthnCredential's re-auth consumes it with the password.
func passkeyReauthGrant(t *testing.T, c *KeyorixCore) {
	t.Helper()
	require.NoError(t, c.storage.CreateMFAStepUpGrant(context.Background(), &models.MFAStepUpGrant{
		UserID: 1, Purpose: models.MFAStepUpPurposeReauth, ExpiresAt: c.now().Add(time.Hour),
	}))
}

func seededCredentialRowID(t *testing.T, db *gorm.DB) uint {
	t.Helper()
	var row models.WebAuthnCredential
	require.NoError(t, db.Where("user_id = ?", 1).First(&row).Error)
	return row.ID
}

func TestFinishWebAuthnRegistration_SessionPurgeFails_RegistrationRefusedOldSessionCannotSurvive(t *testing.T) {
	t.Parallel()
	c, db := newWebAuthnSpecTestCore(t)
	plantSession(t, c, "raw-stolen-session")

	base := c.storage
	c.storage = failSessionPurge(base)
	cred, err := specRegister(t, c)
	c.storage = base

	if err == nil {
		assert.False(t, sessionLive(t, c, "raw-stolen-session"),
			"R1.16: a first passkey reported as registered must not leave a pre-enrolment session live")
	}
	require.Error(t, err, "a registration whose session purge failed must be reported as failed")
	assert.ErrorIs(t, err, ErrStorageReadUnavailable, "the refusal is the retryable storage fault")
	assert.Nil(t, cred)
	enabled, creds := webauthnState(t, c, db)
	assert.False(t, enabled, "the refused registration leaves WebAuthn off")
	assert.Zero(t, creds, "and stores no credential")

	// A new ceremony goes through once the purge does, and ends the old session.
	_, err = specRegister(t, c)
	require.NoError(t, err)
	enabled, creds = webauthnState(t, c, db)
	assert.True(t, enabled)
	assert.Equal(t, int64(1), creds)
	assert.False(t, sessionLive(t, c, "raw-stolen-session"))
}

func TestDeleteWebAuthnCredential_LastOne_SessionPurgeFails_RemovalRefusedOldSessionCannotSurvive(t *testing.T) {
	t.Parallel()
	c, db := newWebAuthnSpecTestCore(t)
	ctx := context.Background()
	seedSpecCredential(t, c, db, 1)
	id := seededCredentialRowID(t, db)
	plantSession(t, c, "raw-stolen-session")

	passkeyReauthGrant(t, c)
	base := c.storage
	c.storage = failSessionPurge(base)
	err := c.DeleteWebAuthnCredential(ctx, 1, id, webauthnTestPassword)
	c.storage = base

	if err == nil {
		assert.False(t, sessionLive(t, c, "raw-stolen-session"),
			"R1.16: a last passkey reported as removed must not leave a session minted under it live")
	}
	require.Error(t, err, "a removal whose session purge failed must be reported as failed")
	assert.ErrorIs(t, err, ErrStorageReadUnavailable, "the refusal is the retryable storage fault")
	enabled, creds := webauthnState(t, c, db)
	assert.True(t, enabled, "the refused removal leaves WebAuthn on")
	assert.Equal(t, int64(1), creds, "and the passkey stored")

	passkeyReauthGrant(t, c) // the first one was spent by the refused attempt's re-auth
	require.NoError(t, c.DeleteWebAuthnCredential(ctx, 1, id, webauthnTestPassword))
	enabled, creds = webauthnState(t, c, db)
	assert.False(t, enabled)
	assert.Zero(t, creds)
	assert.False(t, sessionLive(t, c, "raw-stolen-session"))
}

// A step-up grant earned before the passkey change must not outlive it, on either
// direction of the change.
func TestWebAuthnFactorChange_StepUpGrantsEnded(t *testing.T) {
	t.Parallel()
	c, db := newWebAuthnSpecTestCore(t)
	ctx := context.Background()

	plantStepUpGrant(t, c, c.now().Add(time.Hour))
	cred, err := specRegister(t, c)
	require.NoError(t, err)
	assert.Zero(t, stepUpGrantCount(t, db), "the first passkey must end the step-up grants earned before it")

	plantStepUpGrant(t, c, c.now().Add(time.Hour))
	passkeyReauthGrant(t, c)
	require.NoError(t, c.DeleteWebAuthnCredential(ctx, 1, cred.ID, webauthnTestPassword))
	assert.Zero(t, stepUpGrantCount(t, db), "removing the last passkey must end the step-up grants earned under it")
}

func TestFinishWebAuthnRegistration_StepUpGrantPurgeFails_RegistrationRefused(t *testing.T) {
	t.Parallel()
	c, db := newWebAuthnSpecTestCore(t)
	plantSession(t, c, "raw-stolen-session")
	// The fault: the grant table is gone, so DeleteMFAStepUpGrantsFor fails.
	require.NoError(t, db.Migrator().DropTable(&models.MFAStepUpGrant{}))

	_, err := specRegister(t, c)
	require.Error(t, err, "a registration whose step-up grant purge failed must be reported as failed")
	assert.ErrorIs(t, err, ErrStorageReadUnavailable)
	enabled, creds := webauthnState(t, c, db)
	assert.False(t, enabled)
	assert.Zero(t, creds)
	assert.True(t, sessionLive(t, c, "raw-stolen-session"), "rolled back with the rest")
}
