// session_reuse_audit_owed_test.go — AUDIT-DISCARDED-RESULT-1 (#4718): the
// auth.session_reuse_detected row of a replayed, already-rotated session token is
// owed by the family revocation it triggers. It used to be appended before the
// revocation with its result discarded, so an audit log that refused it left a
// suspected-compromise revocation with no record at all.
package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

func TestRefreshSession_ReuseRowRefusedIsOwedAndTheFamilyStillRevoked(t *testing.T) {
	t.Parallel()
	c, st := newBootstrappedCore(t)
	ctx := context.Background()
	old, _, err := c.Login(ctx, &LoginRequest{Username: "admin", Password: undeliveredTestPassword})
	require.NoError(t, err)
	fresh, err := c.RefreshSession(ctx, old.SessionToken)
	require.NoError(t, err)

	outage := &auditOutage{}
	outage.arm(EventSessionReuseDetected)
	c.storage = failAuditTxStorage(st, outage)
	_, err = c.RefreshSession(ctx, old.SessionToken)
	c.storage = st
	require.Error(t, err, "a replayed token is refused")
	require.Positive(t, outage.fired(), "the reuse row must have been attempted")

	_, err = st.GetSession(ctx, fresh.SessionToken)
	assert.True(t, storage.IsSessionNotFound(err),
		"the audit log never blocks the revocation: the rotated-to descendant is revoked: %v", err)

	pending, err := st.ListPendingAuditEvents(ctx, 0, 10)
	require.NoError(t, err)
	var owed int
	for _, p := range pending {
		if p.EventType == EventSessionReuseDetected {
			owed++
		}
	}
	require.Equal(t, 1, owed, "the refused reuse row is owed (pending record), never silently dropped")

	n, err := c.BackfillPendingAuditEvents(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n, "the backfill writes the owed row once the audit log accepts it")
}
