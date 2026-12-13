package auditverify_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// #5385: the server's first checkpoint tick on an empty trail signs a
// checkpoint with HeadID 0 (and a high-water mark and state row that pin no
// head either). The forger keeps copies of those three rows, later rewrites a
// certified row, erases the newer checkpoints, puts the empty-trail rows back
// and recomputes the chain. A checkpoint that certifies no head is not a trace,
// so the run is not VALID.
func TestNoSignedTrace_ReplayedEmptyTrailCheckpointNotValid(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.core.SetAuditIncrementalVerification(time.Minute, 4)
		_, _, err := e.core.WriteAuditCheckpointIncremental(e.ctx)
		require.NoError(t, err)
		var early models.AuditCheckpoint
		require.NoError(t, e.db.Order("id").First(&early).Error)
		require.Zero(t, early.HeadID, "test bug: the first checkpoint pins a head")
		var earlyMark, earlyState string
		require.NoError(t, e.db.Raw("SELECT value FROM system_metadata WHERE key = 'audit_checkpoint_highwater'").Scan(&earlyMark).Error)
		require.NotEmpty(t, earlyMark, "no high-water mark on the empty trail")
		require.NoError(t, e.db.Raw("SELECT value FROM system_metadata WHERE key = 'audit_verification_state'").Scan(&earlyState).Error)
		require.NotEmpty(t, earlyState, "no state row on the empty trail")
		for range 2 {
			e.log(10, time.Hour)
			_, _, err = e.core.WriteAuditCheckpointIncremental(e.ctx)
			require.NoError(t, err)
		}
		anchor := e.anchorBundle()
		e.exec("UPDATE audit_events SET description = ? WHERE id = 3", "rewritten")
		e.eraseAllCheckpoints()
		require.NoError(t, e.db.Create(&early).Error)
		e.exec("UPDATE system_metadata SET value = ? WHERE key = 'audit_checkpoint_highwater'", earlyMark)
		e.exec("UPDATE system_metadata SET value = ? WHERE key = 'audit_verification_state'", earlyState)
		rechainFrom(t, e.db, 1)

		requireNoSignedTrace(t, e.verify(fixedCheckpointKey, nil))
		e.requireAnchorsCatch(anchor)
	})
}
