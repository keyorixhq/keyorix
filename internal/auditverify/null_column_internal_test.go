package auditverify

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// FIX-AUDIT-VERIFY-1 item 2: legacy rows from before the chain may hold NULL in
// any column (they predate entry_hash and the columns added since); the walk
// counts them as legacy and does not judge them. Only a chained row is BROKEN
// for a NULL (no_signed_trace_test.go).
func TestVerify_NullsOnLegacyRowsBeforeTheChainAreNotBroken(t *testing.T) {
	legacy := []*AuditEventRow{
		{ID: 1, EventType: "secret.read", Description: "legacy 1", EventTime: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), ActorType: "user"},
		{ID: 2, EventType: "secret.read", Description: "legacy 2", EventTime: time.Date(2025, 1, 1, 0, 0, 1, 0, time.UTC), ActorType: "user"},
	}
	chained := survivorRows(2)
	chained[0].ID, chained[1].ID = 3, 4
	db, path := survivorDB(t, append(legacy, chained...)...)
	survivorExec(t, path, `UPDATE audit_events SET ip_address = NULL, description = NULL, diff = NULL, actor_type = NULL,
		prev_hash = NULL, entry_hash = NULL WHERE id <= 2`)

	r := verifyWithKey(t, db, Options{})
	require.Equal(t, VerdictValid, r.Verdict, r.Reason)
	assert.Equal(t, int64(2), r.UnchainedLegacyEvents)
	assert.Equal(t, int64(2), r.ChainedEvents)
}

// A NULL entry_hash after the chain began stays the "removed hash" BROKEN.
func TestVerify_NullEntryHashAfterTheChainBeganIsBroken(t *testing.T) {
	db, path := survivorDB(t, survivorRows(3)...)
	survivorExec(t, path, `UPDATE audit_events SET entry_hash = NULL WHERE id = 2`)

	r := verifyWithKey(t, db, Options{})
	require.Equal(t, VerdictBroken, r.Verdict, r.Reason)
	require.NotNil(t, r.FirstBrokenID)
	assert.Equal(t, uint64(2), *r.FirstBrokenID)
}
