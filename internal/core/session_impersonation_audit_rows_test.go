package core

// session_impersonation_audit_rows_test.go — AUDIT-FAILCLOSED-LOGIN-1 item 4 (#4718):
//
//   - revokeUndeliveredSession and EndImpersonation are revocations: the delete takes
//     effect when its row is refused, and the row is owed (a pending_audit_events
//     record committed with the delete).
//   - StartImpersonation (the sibling grant, same discarded-row shape) commits its
//     session with impersonation.start, or starts nothing.
//
// Red on main: each deleted (or created) the session first and wrote its row through
// c.storage with the result discarded, so the outage leg found no row and no pending
// record (or an impersonation session nobody could see in the audit log).
//
// The outage is failAuditTxStorage (every handle, transaction-scoped ones included).
// SQLite always; PostgreSQL with KEYORIX_TEST_PG_DSN.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func runSessionAuditRows(t *testing.T, fn func(t *testing.T, w *govWorld)) {
	t.Run("sqlite", func(t *testing.T) { fn(t, newGovWorld(t, newCTAReviewSQLite(t))) })
	t.Run("postgres", func(t *testing.T) { fn(t, newGovWorld(t, newCTAReview(t))) })
}

func (w *govWorld) sessionsOf(userID uint) int64 {
	return w.count(&models.Session{}, "user_id = ?", userID)
}

func (w *govWorld) verifyChain() {
	w.t.Helper()
	v, err := w.c.Storage().VerifyAuditChain(context.Background(), nil)
	require.NoError(w.t, err)
	require.True(w.t, v.Valid, "the audit chain must verify: %s", v.Reason)
}

// A sign-in whose session insert committed and then panicked deletes the undelivered
// row even while the audit log refuses its auth.undelivered_session_revoked row. The
// non-transactional insert is mintSessionWith's (createSession); the password login
// commits with its row since LOGIN-OUTAGE-SALVAGE-1 and the invitation accept's
// automatic sign-in since AUDIT-INVENTORY-REPRO-1.
func TestRevokeUndeliveredSession_DeleteTakesEffectAndRowIsOwedWhenAuditRefuses(t *testing.T) {
	runSessionAuditRows(t, func(t *testing.T, w *govWorld) {
		u := w.f.user("undelivered-owed", "")
		base := w.c.storage
		w.c.storage = createSessionThenFail(base, true)
		pendingBefore := w.pending(EventUndeliveredSessionRevoked)
		w.outage.arm(EventUndeliveredSessionRevoked)
		_, err := w.c.mintLoginSession(w.ctx, u.ID, "ua", "198.51.100.9", false)
		fired := w.outage.fired()
		w.outage.arm("")
		w.c.storage = base
		require.ErrorIs(t, err, ErrLoginWritePanicked, "the panicked insert still denies the login")
		require.Positive(t, fired, "revokeUndeliveredSession never appended its row")
		require.Zero(t, w.sessionsOf(u.ID), "the undelivered session is deleted although its row was refused")
		require.Zero(t, w.rows(EventUndeliveredSessionRevoked))
		require.EqualValues(t, 1, w.pending(EventUndeliveredSessionRevoked)-pendingBefore,
			"the refused row must be owed: a pending_audit_events record committed with the delete")

		_, err = w.c.BackfillPendingAuditEvents(w.ctx)
		require.NoError(t, err)
		require.EqualValues(t, 1, w.rows(EventUndeliveredSessionRevoked), "the backfill writes the owed row")
		w.verifyChain()
	})
}

func TestEndImpersonation_EndsAndRowIsOwedWhenAuditRefuses(t *testing.T) {
	runSessionAuditRows(t, func(t *testing.T, w *govWorld) {
		target := w.f.user("imp-end-target", "")
		session, _, err := w.c.StartImpersonation(w.ctx, w.f.adminID, target.ID, "198.51.100.9")
		require.NoError(t, err)
		require.EqualValues(t, 1, w.sessionsOf(target.ID))

		pendingBefore, rowsBefore := w.pending(EventImpersonationEnd), w.rows(EventImpersonationEnd)
		w.outage.arm(EventImpersonationEnd)
		adminID, err := w.c.EndImpersonation(w.ctx, session.SessionToken)
		fired := w.outage.fired()
		w.outage.arm("")
		require.Positive(t, fired, "EndImpersonation never appended impersonation.end")
		require.NoError(t, err, "ending an impersonation is a revocation: the audit log never blocks it")
		require.Equal(t, w.f.adminID, adminID)
		require.Zero(t, w.sessionsOf(target.ID), "the impersonation session ends although its row was refused")
		require.Equal(t, rowsBefore, w.rows(EventImpersonationEnd))
		require.EqualValues(t, 1, w.pending(EventImpersonationEnd)-pendingBefore,
			"the refused impersonation.end row must be owed")

		_, err = w.c.BackfillPendingAuditEvents(w.ctx)
		require.NoError(t, err)
		require.EqualValues(t, 1, w.rows(EventImpersonationEnd)-rowsBefore, "the backfill writes the owed row")
		w.verifyChain()
	})
}

func TestStartImpersonation_RefusedWhenItsRowIsRefused(t *testing.T) {
	runSessionAuditRows(t, func(t *testing.T, w *govWorld) {
		target := w.f.user("imp-start-target", "")
		w.outage.arm(EventImpersonationStart)
		session, _, err := w.c.StartImpersonation(w.ctx, w.f.adminID, target.ID, "198.51.100.9")
		fired := w.outage.fired()
		w.outage.arm("")
		require.Positive(t, fired, "StartImpersonation never appended impersonation.start")
		require.ErrorIs(t, err, ErrMutationAuditUnavailable, "an impersonation whose start row was refused must not start")
		require.Nil(t, session)
		require.Zero(t, w.sessionsOf(target.ID), "the impersonation session rolls back with its refused row")
		require.Zero(t, w.rows(EventImpersonationStart))
		w.verifyChain()
	})
}
