package auditverify_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
)

// Both verifiers name the purged break in the same words, offline with and
// without the published anchor.
func TestPurgeAfterBreak_SameReasonOnlineAndOffline(t *testing.T) {
	onBothBackendsPurge(t, func(t *testing.T, e purgeEnv) {
		e.log(5, 40*24*time.Hour)
		e.log(5, time.Hour)
		_, written, err := e.core.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		require.True(t, written)
		anchor := e.publishedAnchor(t)
		require.NoError(t, e.db.Exec("UPDATE audit_events SET description = 'forged' WHERE id = 3").Error)
		_, err = e.core.PurgeAuditLogs(e.ctx, core.AuditLogRetentionConfig{RetentionDays: 7})
		require.NoError(t, err)

		v, err := e.core.VerifyAuditChain(e.ctx)
		require.NoError(t, err)
		require.False(t, v.Valid)
		require.NotNil(t, v.FirstBrokenID)
		require.Equal(t, uint(3), *v.FirstBrokenID)
		for _, opts := range []auditverify.Options{
			{CheckpointKey: fixedCheckpointKey},
			{CheckpointKey: fixedCheckpointKey, ExternalAnchor: anchor},
		} {
			got, err := auditverify.Verify(e.ctx, e.open(), opts)
			require.NoError(t, err)
			require.Equal(t, auditverify.VerdictBroken, got.Verdict)
			require.NotNil(t, got.FirstBrokenID)
			require.Equal(t, uint64(3), *got.FirstBrokenID)
			require.Contains(t, got.Reason, auditverify.PurgedBreakReason(6, auditverify.PurgedBreak{FirstBrokenID: 3, Kind: "row", Purges: 1}))
		}
		require.Contains(t, v.Reason, auditverify.PurgedBreakReason(6, auditverify.PurgedBreak{FirstBrokenID: 3, Kind: "row", Purges: 1}))
	})
}
