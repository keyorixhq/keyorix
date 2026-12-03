package core

// setup_consume_split_audit_test.go — AUDIT-FAILCLOSED-ACCOUNTS-1 (#4718, ask
// 4718-setup-consume-split (a)): the password-setup consume (completePasswordSetup)
// is two commits.
//
//   - Commit 1 revokes every PAT and ends every session with an owed
//     user.credentials_revoked row: an audit outage never keeps a stolen credential
//     alive.
//   - Commit 2 spends the link, sets the password and creates the session with
//     setup_token.consumed and account.setup_completed in its own transaction: a
//     refused row leaves the link live, the old password in place and no new session.
//
// Red on main: the consume wrote its rows after its one transaction through c.storage
// with the result discarded, so it wrote no user.credentials_revoked row at all and a
// refused setup_token.consumed / account.setup_completed row still completed the reset.
//
// The outage is failAuditTxStorage (every handle, transaction-scoped ones included):
// failLogAuditEventStorage does not wrap transactions, so it cannot reach rows written
// inside one. SQLite always; PostgreSQL with KEYORIX_TEST_PG_DSN.

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// splitSetupPassword is the new password every consume here sets.
const splitSetupPassword = "Split!Setup#Passw0rd-2026"

// setupSplitAccount is a user with one live session and one live PAT and an active
// password_reset_link for them.
func (w *govWorld) setupSplitAccount(tag string) (*models.User, string) {
	w.t.Helper()
	u := w.f.user(tag, "")
	exp := time.Now().Add(time.Hour)
	require.NoError(w.t, w.f.dbA.Create(&models.Session{UserID: u.ID, SessionToken: sha256Hex(tag + "-old-session"), ExpiresAt: &exp}).Error)
	require.NoError(w.t, w.f.dbA.Create(&models.PersonalAccessToken{UserID: u.ID, Name: "ci", TokenHash: sha256Hex(tag + "-pat")}).Error)
	raw := setupPrefix + tag
	w.setupLink(raw, SetupPurposePasswordResetLink, u, exp)
	return u, raw
}

func (w *govWorld) livePATs(userID uint) int64 {
	return w.count(&models.PersonalAccessToken{}, "user_id = ? AND revoked = ?", userID, false)
}

func (w *govWorld) oldPasswordWorks(userID uint) bool {
	w.t.Helper()
	var u models.User
	require.NoError(w.t, w.f.dbA.First(&u, userID).Error)
	return bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte("UserPass123!xyz-long-enough")) == nil
}

// The revocation never waits for the audit log: with user.credentials_revoked refused
// the reset still completes, and the row is owed and backfilled.
func TestCompletePasswordSetup_RevocationRowRefused_RevokesAndRowIsOwed(t *testing.T) {
	runSessionAuditRows(t, func(t *testing.T, w *govWorld) {
		u, raw := w.setupSplitAccount("split-revoke-owed")
		pendingBefore := w.pending(EventUserCredentialsRevoked)
		w.outage.arm(EventUserCredentialsRevoked)
		res, err := w.c.CompleteSetup(w.ctx, raw, splitSetupPassword, "ua", "198.51.100.20")
		fired := w.outage.fired()
		w.outage.arm("")
		require.Positive(t, fired, "the consume never appended user.credentials_revoked")
		require.NoError(t, err, "a refused revocation row never blocks the reset")
		require.NotNil(t, res.Session)
		require.Zero(t, w.livePATs(u.ID), "the PAT is revoked although its row was refused")
		require.EqualValues(t, 1, w.sessionsOf(u.ID), "only the new session is left")
		require.Equal(t, SetupTokenConsumed, w.tokenState(raw))
		require.EqualValues(t, 1, w.pending(EventUserCredentialsRevoked)-pendingBefore,
			"the refused row must be owed: a pending_audit_events record committed with the revocation")

		_, err = w.c.BackfillPendingAuditEvents(w.ctx)
		require.NoError(t, err)
		require.EqualValues(t, 1, w.rows(EventUserCredentialsRevoked), "the backfill writes the owed row")
		w.verifyChain()
	})
}

// The grant fails closed on either of its rows: the link stays live, the old password
// works, no new session exists; only the revocation stays. The same link then works.
func TestCompletePasswordSetup_GrantRowRefused_LinkLiveAndNothingGranted(t *testing.T) {
	for _, event := range []string{"setup_token.consumed", "account.setup_completed"} {
		t.Run(event, func(t *testing.T) {
			runSessionAuditRows(t, func(t *testing.T, w *govWorld) {
				u, raw := w.setupSplitAccount("split-grant-" + event[:5])
				rowsBefore := w.rows(event)
				w.outage.arm(event)
				res, err := w.c.CompleteSetup(w.ctx, raw, splitSetupPassword, "ua", "198.51.100.21")
				fired := w.outage.fired()
				w.outage.arm("")
				require.Positive(t, fired, "the consume never appended %s", event)
				require.Error(t, err, "a refused %s row must refuse the reset", event)
				require.Nil(t, res)
				require.ErrorIs(t, err, ErrSetupPostVerdict, "answered like a dead link")
				require.ErrorIs(t, err, ErrMutationAuditUnavailable)
				require.ErrorIs(t, err, ErrMutationPartiallyApplied)
				require.Equal(t, SetupTokenActive, w.tokenState(raw), "the link is not spent")
				require.True(t, w.oldPasswordWorks(u.ID), "the password is not changed")
				require.Zero(t, w.sessionsOf(u.ID), "no new session; the old one ended with commit 1")
				require.Zero(t, w.livePATs(u.ID), "commit 1's revocation stays")
				require.Equal(t, rowsBefore, w.rows(event))

				res, err = w.c.CompleteSetup(w.ctx, raw, splitSetupPassword, "ua", "198.51.100.21")
				require.NoError(t, err, "the same link works once the audit log is back")
				require.NotNil(t, res.Session)
				require.Equal(t, SetupTokenConsumed, w.tokenState(raw))
				require.False(t, w.oldPasswordWorks(u.ID))
				w.verifyChain()
			})
		})
	}
}

// A session or PAT created with the old password after commit 1 (a login between the
// two commits) ends with commit 2, in the transaction that replaces the password.
func TestCompletePasswordSetup_SessionCreatedBetweenTheCommits_Ends(t *testing.T) {
	runSessionAuditRows(t, func(t *testing.T, w *govWorld) {
		u, raw := w.setupSplitAccount("split-between")
		between := sha256Hex("split-between-late-login")
		injected := false
		// The token-cache invalidator runs right after commit 1, outside any
		// transaction: the window a concurrent old-password login can land in.
		w.c.SetTokenCacheInvalidator(func(string) {
			if injected {
				return
			}
			injected = true
			exp := time.Now().Add(time.Hour)
			require.NoError(t, w.f.dbA.Create(&models.Session{UserID: u.ID, SessionToken: between, ExpiresAt: &exp}).Error)
			require.NoError(t, w.f.dbA.Create(&models.PersonalAccessToken{UserID: u.ID, Name: "late", TokenHash: between}).Error)
		})
		res, err := w.c.CompleteSetup(w.ctx, raw, splitSetupPassword, "ua", "198.51.100.22")
		require.NoError(t, err)
		require.True(t, injected, "the window between the commits was never reached")
		require.Zero(t, w.count(&models.Session{}, "session_token = ?", between), "the between-commits session survived the reset")
		require.EqualValues(t, 1, w.sessionsOf(u.ID), "only the new session is left")
		require.Zero(t, w.livePATs(u.ID), "the between-commits PAT survived the reset")
		require.NotEqual(t, between, res.Session.SessionToken)
	})
}

// A link spent after it was inspected revokes nothing: a losing concurrent consume
// must not end the session the winner just created.
func TestCompletePasswordSetup_LinkSpentAfterInspection_RevokesNothing(t *testing.T) {
	runSessionAuditRows(t, func(t *testing.T, w *govWorld) {
		u, raw := w.setupSplitAccount("split-spent")
		tok, err := w.c.inspectActiveSetupToken(w.ctx, raw)
		require.NoError(t, err)
		ok, err := w.c.Storage().MarkSetupTokenConsumed(w.ctx, tok.ID, time.Now())
		require.NoError(t, err)
		require.True(t, ok)

		_, err = w.c.completePasswordSetup(w.ctx, tok, splitSetupPassword, "ua", "198.51.100.23", nil)
		require.Error(t, err)
		require.False(t, errors.Is(err, ErrSetupPostVerdict), "a spent link is a dead link, not a fault")
		require.EqualValues(t, 1, w.sessionsOf(u.ID), "the session was ended by a dead link")
		require.EqualValues(t, 1, w.livePATs(u.ID), "the PAT was revoked by a dead link")
		require.True(t, w.oldPasswordWorks(u.ID))
	})
}
