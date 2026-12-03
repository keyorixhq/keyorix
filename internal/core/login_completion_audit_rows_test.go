package core

// login_completion_audit_rows_test.go — AUDIT-FAILCLOSED-LOGIN-1 item 2 (#4718): a
// login completed by its second factor (TOTP or recovery code, WebAuthn) or by a
// passkey alone commits its session together with its login row. A row the audit log
// refuses leaves no session, and the call reports ErrMutationAuditUnavailable (the
// transport's 503 audit_unavailable), not a credential verdict: the lockout counter
// stays where the credential check left it.
//
// Red on main: the session was minted first and mfa.login_verified /
// webauthn.login_verified / webauthn.passwordless_login written afterwards through
// c.storage with the result discarded, so the outage leg delivered a session with no
// login row.

import (
	"context"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// loginRefusedByAudit checks the outage leg's outcome: refused with the audit
// sentinel (not as a credential verdict), no session, no login row, counter unchanged.
func loginRefusedByAudit(t *testing.T, db *gorm.DB, o *auditOutage, eventType string, session *models.Session, user *models.User, err error) {
	t.Helper()
	require.Positive(t, o.fired(), "the login never appended %s", eventType)
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "a login whose %s row was refused must not succeed", eventType)
	require.NotErrorIs(t, err, ErrLoginPostVerdict, "the refusal is not a credential verdict: the transport answers 503, not the wrong-credential 401")
	require.Nil(t, session)
	require.NotNil(t, user, "the transport names the account")
	var sessions, rows int64
	require.NoError(t, db.Model(&models.Session{}).Count(&sessions).Error)
	require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", eventType).Count(&rows).Error)
	require.Zero(t, sessions, "the session must roll back with its refused %s row", eventType)
	require.Zero(t, rows)
	var u models.User
	require.NoError(t, db.First(&u, user.ID).Error)
	require.Zero(t, u.FailedLoginAttempts, "an audit refusal after the factor matched is not a failed attempt")
}

func loginRowWritten(t *testing.T, db *gorm.DB, eventType string, session *models.Session, err error) {
	t.Helper()
	require.NoError(t, err)
	require.NotNil(t, session)
	var rows int64
	require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", eventType).Count(&rows).Error)
	require.EqualValues(t, 1, rows, "a delivered login has its %s row", eventType)
}

func TestVerifyMFALogin_AuditRefusalLeavesNoSessionAndGivesTheTOTPStepBack(t *testing.T) {
	t.Parallel()
	c, db, fixed := newMFATestCore(t)
	ctx := context.Background()
	_, secret, err := c.BeginMFAEnrollment(ctx, 1)
	require.NoError(t, err)
	actCode, err := totp.GenerateCode(secret, fixed.Add(-30*time.Second))
	require.NoError(t, err)
	_, err = c.ActivateMFA(ctx, 1, actCode, mfaTestPassword, "")
	require.NoError(t, err)
	code, err := totp.GenerateCode(secret, fixed)
	require.NoError(t, err)

	o := &auditOutage{}
	c.storage = failAuditTxStorage(c.storage, o)
	o.arm("mfa.login_verified")
	ch, err := c.CreateMFAChallenge(ctx, 1)
	require.NoError(t, err)
	session, user, _, err := c.VerifyMFALogin(ctx, ch, code, "ua", "198.51.100.7")
	loginRefusedByAudit(t, db, o, "mfa.login_verified", session, user, err)

	// The step went back: the same code completes a fresh challenge once the audit
	// log accepts the row.
	o.arm("")
	ch, err = c.CreateMFAChallenge(ctx, 1)
	require.NoError(t, err)
	session, _, _, err = c.VerifyMFALogin(ctx, ch, code, "ua", "198.51.100.7")
	loginRowWritten(t, db, "mfa.login_verified", session, err)
}

func TestVerifyMFALogin_RecoveryCodeLoginRefusedWhenItsRowsAreRefused(t *testing.T) {
	t.Parallel()
	c, db, fixed := newMFATestCore(t)
	ctx := context.Background()
	_, secret, err := c.BeginMFAEnrollment(ctx, 1)
	require.NoError(t, err)
	actCode, err := totp.GenerateCode(secret, fixed.Add(-30*time.Second))
	require.NoError(t, err)
	codes, err := c.ActivateMFA(ctx, 1, actCode, mfaTestPassword, "")
	require.NoError(t, err)
	require.NotEmpty(t, codes)

	o := &auditOutage{}
	c.storage = failAuditTxStorage(c.storage, o)
	o.arm("mfa.recovery_used")
	ch, err := c.CreateMFAChallenge(ctx, 1)
	require.NoError(t, err)
	session, user, _, err := c.VerifyMFALogin(ctx, ch, codes[0], "ua", "198.51.100.7")
	loginRefusedByAudit(t, db, o, "mfa.recovery_used", session, user, err)
	var verified int64
	require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", "mfa.login_verified").Count(&verified).Error)
	require.Zero(t, verified, "both rows commit with the session or neither does")
}

func TestFinishWebAuthnLogin_AuditRefusalLeavesNoSession(t *testing.T) {
	t.Parallel()
	c, db := newWebAuthnSpecTestCore(t)
	ctx := context.Background()
	seedSpecCredential(t, c, db, 1)
	ch, err := c.CreateMFAChallenge(ctx, 1)
	require.NoError(t, err)
	parsed, challenge := specLoginAssertion(t)
	token, err := c.storeWebAuthnSession(ctx, 1, "login", &webauthn.SessionData{Challenge: challenge, UserID: specWebAuthnID(1)})
	require.NoError(t, err)

	o := &auditOutage{}
	c.storage = failAuditTxStorage(c.storage, o)
	o.arm("webauthn.login_verified")
	session, user, _, err := c.FinishWebAuthnLogin(ctx, ch, token, "ua", "198.51.100.7", parsed)
	loginRefusedByAudit(t, db, o, "webauthn.login_verified", session, user, err)
}

func TestFinishWebAuthnPasswordlessLogin_AuditRefusalLeavesNoSession(t *testing.T) {
	t.Parallel()
	c, db := newWebAuthnSpecTestCore(t)
	ctx := context.Background()
	seedSpecCredential(t, c, db, 1)
	parsed, challenge := specLoginAssertion(t)
	parsed.Response.UserHandle = specWebAuthnID(1)
	token, err := c.storeWebAuthnSession(ctx, 0, "passwordless", &webauthn.SessionData{Challenge: challenge})
	require.NoError(t, err)

	o := &auditOutage{}
	c.storage = failAuditTxStorage(c.storage, o)
	o.arm("webauthn.passwordless_login")
	session, user, _, err := c.FinishWebAuthnPasswordlessLogin(ctx, token, "ua", "198.51.100.7", parsed)
	loginRefusedByAudit(t, db, o, "webauthn.passwordless_login", session, user, err)
}
