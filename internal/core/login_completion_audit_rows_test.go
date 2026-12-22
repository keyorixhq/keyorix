package core

// login_completion_audit_rows_test.go — AUDIT-FAILCLOSED-LOGIN-1 item 2 (#4718): a
// login completed by its second factor (TOTP or recovery code, WebAuthn) or by a
// passkey alone commits its session together with its login row. A row the audit log
// refuses leaves no session. AUTH-OUTAGE-DEC-1 (#5098): the refusal comes after the
// factor matched, so it is post-verdict (ErrLoginPostVerdict, ErrMutationAuditUnavailable
// kept in the chain) and counted toward the lockout exactly like a wrong factor; the
// transport answers the wrong-factor 401, never a 503 that would confirm the factor.
//
// Red on main: the session was minted first and mfa.login_verified /
// webauthn.login_verified / webauthn.passwordless_login written afterwards through
// c.storage with the result discarded, so the outage leg delivered a session with no
// login row.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// loginRefusedByAudit checks the outage leg's outcome: refused post-verdict (the
// transport's wrong-factor 401), no session, no login row, and the lockout counter
// where a wrong factor leaves it (wantFailed: 1, or 0 on the passwordless path, which
// never counts a failed assertion).
func loginRefusedByAudit(t *testing.T, db *gorm.DB, o *auditOutage, eventType string, wantFailed int, session *models.Session, user *models.User, err error) {
	t.Helper()
	require.Positive(t, o.fired(), "the login never appended %s", eventType)
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "a login whose %s row was refused must not succeed", eventType)
	require.ErrorIs(t, err, ErrLoginPostVerdict, "the factor matched: the refusal must answer like a wrong factor (401), not a distinct 503 (#5098)")
	require.Nil(t, session)
	require.NotNil(t, user, "the transport names the account")
	var sessions, rows int64
	require.NoError(t, db.Model(&models.Session{}).Count(&sessions).Error)
	require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", eventType).Count(&rows).Error)
	require.Zero(t, sessions, "the session must roll back with its refused %s row", eventType)
	require.Zero(t, rows)
	var u models.User
	require.NoError(t, db.First(&u, user.ID).Error)
	require.Equal(t, wantFailed, u.FailedLoginAttempts, "an audit refusal after the factor matched counts exactly like a wrong factor (#5098)")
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
	c.SetLoginLockoutPolicy(postVerdictParityPolicy) // counted like a wrong factor (#5098)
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
	loginRefusedByAudit(t, db, o, "mfa.login_verified", 1, session, user, err)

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
	c.SetLoginLockoutPolicy(postVerdictParityPolicy) // counted like a wrong factor (#5098)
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
	loginRefusedByAudit(t, db, o, "mfa.recovery_used", 1, session, user, err)
	var verified int64
	require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", "mfa.login_verified").Count(&verified).Error)
	require.Zero(t, verified, "both rows commit with the session or neither does")
}

// TestVerifyMFALogin_RecoveryCodeRefusalMatchesTheTOTPRefusal is the recovery-code leg
// of the #5098 byte test, at the core: the handler byte tests compare the transport's
// answer; this one pins what the transport is given. The refusal is armed on
// mfa.login_verified in BOTH legs (the recovery leg writes mfa.recovery_used first, so
// its row must roll back with the refused one), which makes the returned error text
// byte-equal too. A refused recovery-code login must leave the same audit rows (none
// of its own, the transport audits auth.login_error), the same lockout columns, no
// session and the same error chain as the refused TOTP login. What it guards: a
// recovery-code path that diverges from the TOTP path (a row that commits alone, a
// lockout cost that differs, a distinguishable error) would tell a prober which kind
// of factor matched.
func TestVerifyMFALogin_RecoveryCodeRefusalMatchesTheTOTPRefusal(t *testing.T) {
	t.Parallel()
	forMFAParityBackends(t, recoveryCodeRefusalMatchesTheTOTPRefusal)
}

func recoveryCodeRefusalMatchesTheTOTPRefusal(t *testing.T, mk mfaCoreFactory) {
	type outcome struct {
		errText      string
		isAuditDown  bool
		isPostVerdct bool
		newRows      []string
		sessions     int64
		failed       int
		lockedUntil  bool
	}
	leg := func(t *testing.T, recovery bool) outcome {
		t.Helper()
		c, db, fixed := mk(t)
		c.SetLoginLockoutPolicy(postVerdictParityPolicy)
		ctx := context.Background()
		_, secret, err := c.BeginMFAEnrollment(ctx, 1)
		require.NoError(t, err)
		actCode, err := totp.GenerateCode(secret, fixed.Add(-30*time.Second))
		require.NoError(t, err)
		codes, err := c.ActivateMFA(ctx, 1, actCode, mfaTestPassword, "")
		require.NoError(t, err)
		require.NotEmpty(t, codes)
		factor, err := totp.GenerateCode(secret, fixed)
		require.NoError(t, err)
		if recovery {
			factor = codes[0]
		}
		rows := func() []string {
			var evs []models.AuditEvent
			require.NoError(t, db.Order("id").Find(&evs).Error)
			out := make([]string, 0, len(evs))
			for _, e := range evs {
				out = append(out, e.EventType+"|"+e.Description)
			}
			return out
		}
		before := rows()

		o := &auditOutage{}
		c.storage = failAuditTxStorage(c.storage, o)
		o.arm("mfa.login_verified")
		ch, err := c.CreateMFAChallenge(ctx, 1)
		require.NoError(t, err)
		session, user, _, err := c.VerifyMFALogin(ctx, ch, factor, "ua", "198.51.100.7")
		require.Positive(t, o.fired(), "the refusal never fired: the factor did not match and this proves nothing")
		require.Nil(t, session)
		require.NotNil(t, user)
		require.Error(t, err)

		var res outcome
		res.errText = err.Error()
		res.isAuditDown = errors.Is(err, ErrMutationAuditUnavailable)
		res.isPostVerdct = errors.Is(err, ErrLoginPostVerdict)
		res.newRows = rows()[len(before):]
		require.NoError(t, db.Model(&models.Session{}).Count(&res.sessions).Error)
		var u models.User
		require.NoError(t, db.First(&u, user.ID).Error)
		res.failed, res.lockedUntil = u.FailedLoginAttempts, u.LoginLockedUntil != nil
		return res
	}

	totpLeg := leg(t, false)
	recoveryLeg := leg(t, true)

	require.True(t, totpLeg.isAuditDown && totpLeg.isPostVerdct, "control: the TOTP refusal is post-verdict")
	require.Equal(t, 1, totpLeg.failed, "control: the refusal counts once, like a wrong code")
	require.Zero(t, totpLeg.sessions)
	require.Empty(t, totpLeg.newRows, "control: a refused login adds no audit row of its own")
	require.Equal(t, totpLeg, recoveryLeg, "a refused recovery-code login must be indistinguishable from a refused TOTP login: same error text and chain, same audit rows, same lockout cost, no session")
}

// TestVerifyMFALogin_RecoveryRowRefusedCostsTheSameAsAWrongCode is the recovery-code
// leg of the #5098 parity claim, next to the TOTP leg above and under the handler's
// TestVerifyMFA_RecoveryRowRefusedIsIdenticalToAWrongCode. Both runs start at
// threshold-1, so the attempt under test is the one that trips the lock: the control
// is a wrong code, the probe a VALID recovery code whose mfa.recovery_used row the
// audit log refuses. Whether the account locks must not tell the two apart.
func TestVerifyMFALogin_RecoveryRowRefusedCostsTheSameAsAWrongCode(t *testing.T) {
	t.Parallel()
	forMFAParityBackends(t, recoveryRowRefusedCostsTheSameAsAWrongCode)
}

func recoveryRowRefusedCostsTheSameAsAWrongCode(t *testing.T, mk mfaCoreFactory) {
	ctx := context.Background()

	cc, cdb, cfixed := mk(t)
	cc.SetLoginLockoutPolicy(postVerdictParityPolicy)
	activateMFAForTest(t, cc, cfixed)
	putAtThresholdMinusOne(t, cdb, 1)
	cch, err := cc.CreateMFAChallenge(ctx, 1)
	require.NoError(t, err)
	csession, cuser, _, cerr := cc.VerifyMFALogin(ctx, cch, "000000", "ua", "198.51.100.7")
	require.EqualError(t, cerr, "invalid code", "control: a wrong code is refused as a wrong code, not as a fault")
	require.Nil(t, csession)
	require.NotNil(t, cuser, "control: the transport names the account")
	control := readLockoutState(t, cdb, 1)

	pc, pdb, pfixed := mk(t)
	pc.SetLoginLockoutPolicy(postVerdictParityPolicy)
	_, codes := activateMFAForTest(t, pc, pfixed)
	require.NotEmpty(t, codes)
	putAtThresholdMinusOne(t, pdb, 1)
	o := &auditOutage{}
	pc.storage = failAuditTxStorage(pc.storage, o)
	o.arm("mfa.recovery_used")
	pch, err := pc.CreateMFAChallenge(ctx, 1)
	require.NoError(t, err)
	psession, puser, _, perr := pc.VerifyMFALogin(ctx, pch, codes[0], "ua", "198.51.100.7")
	require.Positive(t, o.fired(), "premise: the recovery code matched and its row was refused")
	require.ErrorIs(t, perr, ErrLoginPostVerdict)
	require.ErrorIs(t, perr, ErrMutationAuditUnavailable)
	require.Nil(t, psession)
	require.NotNil(t, puser, "the transport names the account, as for the wrong code")
	probe := readLockoutState(t, pdb, 1)

	requireSameLockoutCost(t, control, probe, "VerifyMFALogin/recovery-row-refused")
}

func TestFinishWebAuthnLogin_AuditRefusalLeavesNoSession(t *testing.T) {
	t.Parallel()
	c, db := newWebAuthnSpecTestCore(t)
	c.SetLoginLockoutPolicy(postVerdictParityPolicy) // counted like a wrong factor (#5098)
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
	loginRefusedByAudit(t, db, o, "webauthn.login_verified", 1, session, user, err)
}

func TestFinishWebAuthnPasswordlessLogin_AuditRefusalLeavesNoSession(t *testing.T) {
	t.Parallel()
	c, db := newWebAuthnSpecTestCore(t)
	c.SetLoginLockoutPolicy(postVerdictParityPolicy) // counted like a wrong factor (#5098)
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
	loginRefusedByAudit(t, db, o, "webauthn.passwordless_login", 0, session, user, err)
}
