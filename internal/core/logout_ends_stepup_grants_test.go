// logout_ends_stepup_grants_test.go — ADR-135 D3: a logout and an own session revoke
// delete every MFA step-up grant of the user (restricted-secret-read and reauth) in
// the same transaction as the session, also when another session of the user is
// still live. A failed grant delete deletes nothing (no session gone with a grant
// left live). Each test runs on file-backed SQLite and on PostgreSQL
// (KEYORIX_TEST_PG_DSN; that leg skips without it).
package core

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// stepUpLogoutWorld is alice with TOTP active, the restricted-read step-up gate on,
// and a clock the test moves forward one TOTP step at a time (each code is single-use).
type stepUpLogoutWorld struct {
	c      *KeyorixCore
	db     *gorm.DB
	secret string
	codes  []string // recovery codes
	clock  atomic.Int64
}

func newStepUpLogoutWorld(t *testing.T, mk mfaCoreFactory) *stepUpLogoutWorld {
	t.Helper()
	c, db, fixed := mk(t)
	require.NoError(t, db.AutoMigrate(&models.PersonalAccessToken{}))
	w := &stepUpLogoutWorld{c: c, db: db}
	w.clock.Store(fixed.UnixNano())
	c.now = func() time.Time { return time.Unix(0, w.clock.Load()).UTC() }
	c.SetClassificationRestrictedRequiresMFAStepUp(true, 15)
	w.secret, w.codes = activateMFAForTest(t, c, fixed)
	return w
}

// nextCode moves the clock one TOTP step on and returns that step's code.
func (w *stepUpLogoutWorld) nextCode(t *testing.T) string {
	t.Helper()
	w.clock.Add(int64(30 * time.Second))
	code, err := totp.GenerateCode(w.secret, time.Unix(0, w.clock.Load()))
	require.NoError(t, err)
	return code
}

// login signs alice in with her password and a TOTP code (the second factor).
func (w *stepUpLogoutWorld) login(t *testing.T) *models.Session {
	t.Helper()
	ctx := context.Background()
	_, _, err := w.c.Login(ctx, &LoginRequest{Username: "alice", Password: mfaTestPassword})
	require.ErrorIs(t, err, ErrMFARequired)
	ch, err := w.c.CreateMFAChallenge(ctx, 1)
	require.NoError(t, err)
	sess, _, _, err := w.c.VerifyMFALogin(ctx, ch, w.nextCode(t), "ua", "1.2.3.4")
	require.NoError(t, err)
	return sess
}

// stepUp confirms the second factor again, minting the restricted-read grant, and
// plants a reauth-purpose grant next to it, so both purposes are live.
func (w *stepUpLogoutWorld) stepUp(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, w.c.VerifyMFAStepUp(ctx, 1, w.nextCode(t)))
	require.NoError(t, w.c.storage.CreateMFAStepUpGrant(ctx, &models.MFAStepUpGrant{
		UserID: 1, Purpose: models.MFAStepUpPurposeReauth, ExpiresAt: w.c.now().Add(15 * time.Minute),
	}))
	require.EqualValues(t, 2, stepUpGrantCount(t, w.db))
}

// pat mints a personal access token for alice and returns its raw value.
func (w *stepUpLogoutWorld) pat(t *testing.T) string {
	t.Helper()
	res, err := w.c.CreateOwnPAT(context.Background(), 1, "ci", nil, nil, 0, 0, nil)
	require.NoError(t, err)
	return res.PlainToken
}

// patRead runs the restricted-secret read gate for the user behind a PAT, the check a
// secret read authenticated by that PAT goes through.
func (w *stepUpLogoutWorld) patRead(t *testing.T, raw string) error {
	t.Helper()
	ctx := context.Background()
	u, _, _, _, err := w.c.ValidatePATToken(ctx, raw)
	require.NoError(t, err)
	return w.c.checkRestrictedSecretReadApproval(ctx, &models.SecretNode{Name: "db-password", Classification: ClassificationRestricted}, u.ID)
}

func TestLogout_EndsStepUpGrants_PATReadOfRestrictedSecretRefused(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		w := newStepUpLogoutWorld(t, mk)
		sess := w.login(t)
		w.stepUp(t)
		pat := w.pat(t)
		require.NoError(t, w.patRead(t, pat), "premise: the PAT reads the restricted secret under the step-up grant")

		require.NoError(t, w.c.Logout(context.Background(), sess.SessionToken))

		assert.Zero(t, stepUpGrantCount(t, w.db), "logout must end every step-up grant of the user, both purposes")
		err := w.patRead(t, pat)
		require.ErrorIs(t, err, ErrPermissionDenied, "after logout the PAT must not read a restricted secret without a new step-up")
		assert.Contains(t, err.Error(), "re-authenticate with your second factor")
	})
}

// TestLogout_OtherLiveSession_KeptButMustConfirmAgain is ADR-135 D3's second-session
// rule: the grants end even though session A is still live; A stays signed in and
// reads restricted secrets again only after a new step-up.
func TestLogout_OtherLiveSession_KeptButMustConfirmAgain(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		w := newStepUpLogoutWorld(t, mk)
		a := w.login(t)
		b := w.login(t)
		w.stepUp(t) // in session A; the grant is per user
		pat := w.pat(t)
		require.NoError(t, w.patRead(t, pat))

		require.NoError(t, w.c.Logout(context.Background(), b.SessionToken))

		assert.False(t, sessionLive(t, w.c, b.SessionToken), "the logged-out session is gone")
		assert.True(t, sessionLive(t, w.c, a.SessionToken), "the other session stays live")
		assert.Zero(t, stepUpGrantCount(t, w.db), "the grant minted in session A ends with the logout of session B")
		require.ErrorIs(t, w.patRead(t, pat), ErrPermissionDenied)

		w.stepUp(t)
		assert.NoError(t, w.patRead(t, pat), "a new step-up opens the restricted read again")
	})
}

func TestRevokeOwnSession_EndsStepUpGrants_OtherSessionMustConfirmAgain(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		w := newStepUpLogoutWorld(t, mk)
		a := w.login(t)
		b := w.login(t)
		w.stepUp(t)
		pat := w.pat(t)
		require.NoError(t, w.patRead(t, pat))

		require.NoError(t, w.c.RevokeOwnSession(context.Background(), 1, b.ID))

		assert.False(t, sessionLive(t, w.c, b.SessionToken))
		assert.True(t, sessionLive(t, w.c, a.SessionToken))
		assert.Zero(t, stepUpGrantCount(t, w.db), "an own session revoke ends every step-up grant of the user")
		require.ErrorIs(t, w.patRead(t, pat), ErrPermissionDenied)

		var ev models.AuditEvent
		require.NoError(t, w.db.Where("event_type = ?", EventSessionRevoked).First(&ev).Error)
		assert.Contains(t, ev.Description, "step-up grants were ended", "the session.revoked row records that the grants ended")
	})
}

// TestLogout_GrantDeleteFails_SessionKept: the grant delete failing rolls the session
// delete back, so the caller gets a storage failure (500, not the 401 of an
// already-gone session) and can retry; never a session gone with a grant left live.
func TestLogout_GrantDeleteFails_SessionKept(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		w := newStepUpLogoutWorld(t, mk)
		sess := w.login(t)
		// The fault: the grant table is gone, so DeleteMFAStepUpGrantsFor fails.
		require.NoError(t, w.db.Migrator().DropTable(&models.MFAStepUpGrant{}))

		err := w.c.Logout(context.Background(), sess.SessionToken)
		require.Error(t, err, "a logout whose grant delete failed must be reported as failed")
		assert.NotErrorIs(t, err, ErrSessionNotFound)
		assert.True(t, sessionLive(t, w.c, sess.SessionToken), "the session delete is rolled back with the grant delete")
	})
}

func TestRevokeOwnSession_GrantDeleteFails_SessionKept(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		w := newStepUpLogoutWorld(t, mk)
		w.login(t)
		b := w.login(t)
		require.NoError(t, w.db.Migrator().DropTable(&models.MFAStepUpGrant{}))

		require.Error(t, w.c.RevokeOwnSession(context.Background(), 1, b.ID))
		assert.True(t, sessionLive(t, w.c, b.SessionToken), "the session delete is rolled back with the grant delete")
	})
}

// TestRevokeUserSessions_EndsStepUpGrants_PATReadOfRestrictedSecretRefused is ADR-135
// D3 carried to the admin force-logout (FABLE-INFOSEC-RACE-1 D-4 (a), gap G-4): the
// grants end with the sessions, so a PAT of the user is refused the restricted read
// until a new step-up.
func TestRevokeUserSessions_EndsStepUpGrants_PATReadOfRestrictedSecretRefused(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		w := newStepUpLogoutWorld(t, mk)
		adminID := w.admin(t)
		w.login(t)
		w.stepUp(t)
		pat := w.pat(t)
		require.NoError(t, w.patRead(t, pat), "premise: the PAT reads the restricted secret under the step-up grant")

		n, err := w.c.RevokeUserSessions(context.Background(), adminID, 1)
		require.NoError(t, err)
		require.Equal(t, 1, n)

		assert.Zero(t, stepUpGrantCount(t, w.db), "an admin force-logout must end every step-up grant of the user, both purposes")
		require.ErrorIs(t, w.patRead(t, pat), ErrPermissionDenied, "after a force-logout the PAT must not read a restricted secret without a new step-up")
	})
}

// TestRevokeUserSessions_GrantDeleteFails_SessionsKept: the grant delete failing rolls
// the session delete back, so the admin sees a failed revoke and retries; never the
// sessions gone with a grant left live.
func TestRevokeUserSessions_GrantDeleteFails_SessionsKept(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		w := newStepUpLogoutWorld(t, mk)
		adminID := w.admin(t)
		sess := w.login(t)
		require.NoError(t, w.db.Migrator().DropTable(&models.MFAStepUpGrant{}))

		_, err := w.c.RevokeUserSessions(context.Background(), adminID, 1)
		require.Error(t, err, "a force-logout whose grant delete failed must be reported as failed")
		assert.True(t, sessionLive(t, w.c, sess.SessionToken), "the session delete is rolled back with the grant delete")
	})
}
