package auditverify_test

// AUDIT-TRUNCATE-PROOF-NOV-1, retention interplay. A retention purge legitimately
// removes OLD rows and credits them (signed purged_events in the retention anchor)
// to the checkpoint / high-water comparison. That credit must neither turn a
// sanctioned purge into a "truncation" nor hide a real tail cut made on top of it.
// Same harness as truncation_proof_test.go: real writer, SQLite and (with
// KEYORIX_TEST_PG_DSN) Postgres, verdict AND message class asserted.

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
)

// purgedChain: 5 old + 5 recent events, a checkpoint certifying all 10, then a
// sanctioned purge of the 5 old ones. Survivors are #6..#10 plus the
// system.audit_purge event (#11): 6 chained + 5 purged = 11.
func (e *truncEnv) purgedChain() {
	e.t.Helper()
	e.log(5, 40*24*time.Hour)
	e.log(5, time.Hour)
	cp, written, err := e.core.WriteAuditCheckpoint(e.ctx)
	require.NoError(e.t, err)
	require.True(e.t, written)
	require.Equal(e.t, int64(10), cp.ChainedEvents)
	res, err := e.core.PurgeAuditLogs(e.ctx, core.AuditLogRetentionConfig{RetentionDays: 7})
	require.NoError(e.t, err)
	require.Equal(e.t, int64(5), res.DeletedCount)
}

// A sanctioned purge is NOT reported as truncation: VALID with the key, the gap
// authenticated as sanctioned, the 5 purged rows credited, and nothing in the
// verdict text talks about truncation. The server's online verdict agrees.
func TestTruncationProof_Retention_LegitimatePurgeIsNotTruncation(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.purgedChain()

		r := e.verify(fixedCheckpointKey, nil)
		require.Equal(t, auditverify.VerdictValid, r.Verdict, "reason: %s", r.Reason)
		require.NotContains(t, r.Reason, "truncat")
		require.True(t, r.RetentionGap.Present)
		require.True(t, r.RetentionGap.Sanctioned)
		require.Equal(t, int64(5), r.PurgedEvents)
		require.Equal(t, int64(6), r.ChainedEvents)
		require.True(t, r.Checkpoint.Authenticated)

		v, err := e.core.VerifyAuditChain(e.ctx)
		require.NoError(t, err)
		require.True(t, v.Valid, "online: %s", v.Reason)
	})
}

// A purge PLUS extra tail deletion IS reported as truncation, and the message says
// the purge was credited (so the 5 purged rows did not mask the 2 cut ones).
func TestTruncationProof_Retention_PurgePlusTailDeletionIsTruncation(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.purgedChain()
		_, written, err := e.core.WriteAuditCheckpoint(e.ctx) // certifies 6 + 5 = 11
		require.NoError(t, err)
		require.True(t, written)

		e.exec("DELETE FROM audit_events WHERE id > (SELECT MAX(id) FROM audit_events) - 2")

		r := e.verify(fixedCheckpointKey, nil)
		requireBroken(t, r, classHighWaterTruncation)
		require.Contains(t, r.Reason, "plus 5 removed by signed retention purges")

		v, err := e.core.VerifyAuditChain(e.ctx)
		require.NoError(t, err)
		require.False(t, v.Valid)
	})
}

// Same attack when the newest checkpoint predates the purge (certifies 10): the
// purge event and the surviving tail are not yet certified, so only a cut that
// reaches below the certified length is detectable. 3 rows cut leaves 3 + 5 = 8
// < 10, which must be caught; the purged rows are credited exactly once.
func TestTruncationProof_Retention_PurgePlusTailDeletion_CheckpointPredatesPurge(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.purgedChain()
		e.exec("DELETE FROM audit_events WHERE id > (SELECT MAX(id) FROM audit_events) - 3")

		r := e.verify(fixedCheckpointKey, nil)
		requireBroken(t, r, classHighWaterTruncation)
		require.Contains(t, r.Reason, "plus 5 removed by signed retention purges")
	})
}
