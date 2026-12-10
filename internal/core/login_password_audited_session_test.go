package core

// login_password_audited_session_test.go — AUDIT-OUTAGE-FOLLOWUP-1 item 3: the
// password-only login mints its session with its auth.login row in ONE transaction
// (mintAuditedLoginSession), as the TOTP / recovery-code / passkey / SSO logins have
// since #4718. A login widens access, so it commits with its row or not at all: a
// row the audit log refuses leaves no session, and the login is denied like a wrong
// password (post-verdict: counted toward the lockout, ErrLoginPostVerdict), so the
// refusal confirms nothing about the password.
//
// Red on main: the session committed alone and the transport wrote auth.login after
// delivery (goSafe), so no auth.login row existed when the call returned and a
// refused row did not stop the login.
//
// SQLite always; PostgreSQL with KEYORIX_TEST_PG_DSN.

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const passwordLoginPassword = "UserPass123!xyz-long-enough"

func TestPasswordLogin_SessionCommitsWithItsLoginRow(t *testing.T) {
	run := func(t *testing.T, w *govWorld) {
		w.c.SetLoginLockoutPolicy(LoginLockoutPolicy{Enabled: true, MaxAttempts: 3, Window: time.Hour, BaseCooldown: time.Minute, MaxCooldown: time.Hour})
		login := func(username, password string) (*models.Session, *models.User, *LoginCompletion, error) {
			s, u, _, lc, err := w.c.LoginWithIdentityPending(w.ctx, &LoginRequest{Username: username, Password: password, IPAddress: "192.0.2.7", UserAgent: "item3"})
			return s, u, lc, err
		}
		failures := func(uid uint) int {
			var u models.User
			require.NoError(t, w.f.dbA.First(&u, uid).Error)
			return u.FailedLoginAttempts
		}
		sessions := func(uid uint) int64 { return w.count(&models.Session{}, "user_id = ?", uid) }

		// Up: the row exists when the call returns, before any transport runs.
		ok := w.f.user("pwlogin-ok", "")
		rowsBefore := w.rows("auth.login")
		s, _, lc, err := login("pwlogin-ok", passwordLoginPassword)
		require.NoError(t, err)
		require.NotNil(t, s)
		lc.Succeeded(w.ctx)
		require.EqualValues(t, 1, w.rows("auth.login")-rowsBefore, "the login's auth.login row must commit with its session")
		require.EqualValues(t, 1, w.count(&models.AuditEvent{}, "event_type = ? AND user_id = ?", "auth.login", ok.ID))
		require.False(t, s.SetupOnly)

		// Down: the row is refused, so the session never existed, and the denial is
		// a wrong password's: post-verdict, counted.
		down := w.f.user("pwlogin-down", "")
		rowsBefore = w.rows("auth.login")
		w.outage.arm("auth.login")
		s, u, lc, err := login("pwlogin-down", passwordLoginPassword)
		fired := w.outage.fired()
		w.outage.arm("")
		require.Positive(t, fired, "the password login never appended auth.login inside its transaction")
		require.Error(t, err)
		require.True(t, errors.Is(err, ErrLoginPostVerdict), "a refused row after the password matched is post-verdict: %v", err)
		require.True(t, errors.Is(err, ErrMutationAuditUnavailable), "%v", err)
		require.Nil(t, s)
		require.Nil(t, lc)
		require.NotNil(t, u, "the transport audits auth.login_error for the named account")
		require.Zero(t, sessions(down.ID), "a refused login row must leave no session")
		require.Equal(t, rowsBefore, w.rows("auth.login"))

		wrong := w.f.user("pwlogin-wrong", "")
		_, _, _, werr := login("pwlogin-wrong", "wrong-password-xyz")
		require.Error(t, werr)
		require.Equal(t, failures(wrong.ID), failures(down.ID), "a refused row must cost the lockout what a wrong password costs")
		require.Equal(t, 1, failures(down.ID))

		// A setup-only session (#3024) is minted the same way and stays setup-only.
		w.c.SetRequireMFA(true)
		defer w.c.SetRequireMFA(false)
		setup := w.f.user("pwlogin-setup", "")
		require.NoError(t, w.f.dbA.Model(&models.User{}).Where("id = ?", setup.ID).Update("account_state", AccountPendingFirstLogin).Error)
		rowsBefore = w.rows("auth.login")
		s, _, lc, err = login("pwlogin-setup", passwordLoginPassword)
		require.NoError(t, err)
		lc.Succeeded(w.ctx)
		require.True(t, s.SetupOnly, "an account owing both setup steps gets a setup-only session")
		require.EqualValues(t, 1, w.rows("auth.login")-rowsBefore)
	}
	t.Run("sqlite", func(t *testing.T) { run(t, newGovWorld(t, newCTAReviewSQLite(t))) })
	t.Run("postgres", func(t *testing.T) { run(t, newGovWorld(t, newCTAReview(t))) })
}
