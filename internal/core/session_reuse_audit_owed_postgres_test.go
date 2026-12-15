package core

// session_reuse_audit_owed_postgres_test.go — AUDIT-DISCARDED-RESULT-2 (#4718):
// TestRefreshSession_ReuseRowRefusedIsOwedAndTheFamilyStillRevoked on PostgreSQL,
// where the failed pending-record write aborts the transaction, driven on replica
// A of the ctaReview fixture. Skipped without KEYORIX_TEST_PG_DSN.

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

func TestRefreshSession_ReuseRowRefusedIsOwedAndTheFamilyStillRevoked_Postgres(t *testing.T) {
	w := newGovWorld(t, newCTAReview(t))
	u := w.f.user("reuse-pg", "")
	old, _, err := w.c.Login(w.ctx, &LoginRequest{Username: u.Username, Password: auditDiscardedPGPassword})
	require.NoError(t, err)
	fresh, err := w.c.RefreshSession(w.ctx, old.SessionToken)
	require.NoError(t, err)
	rowsBefore, pendingBefore := w.rows(EventSessionReuseDetected), w.pending(EventSessionReuseDetected)

	w.outage.arm(EventSessionReuseDetected)
	_, err = w.c.RefreshSession(w.ctx, old.SessionToken)
	fired := w.outage.fired()
	w.outage.arm("")

	require.Error(t, err, "a replayed token is refused")
	require.Positive(t, fired, "the %s row must have been attempted", EventSessionReuseDetected)
	_, err = w.c.Storage().GetSession(w.ctx, fresh.SessionToken)
	require.True(t, storage.IsSessionNotFound(err), "the family is revoked although its row was refused: %v", err)
	require.Equal(t, rowsBefore, w.rows(EventSessionReuseDetected), "the refused row must not exist")
	require.EqualValues(t, 1, w.pending(EventSessionReuseDetected)-pendingBefore,
		"the refused row is owed: a pending_audit_events record committed with the revocation")
	_, err = w.c.BackfillPendingAuditEvents(w.ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, w.rows(EventSessionReuseDetected)-rowsBefore, "the backfill writes the owed row")
}
