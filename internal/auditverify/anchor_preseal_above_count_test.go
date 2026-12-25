package auditverify_test

// INFOSEC-AUDIT-VERIFY-1 row 20 (fix-later test 2): a sharper control than
// TestAnchorRead_PreSealAndPostSealAnchors_NotBroken. There the pre-seal
// anchor sits far below the surviving count, so a reader that ignored the
// seal and counted that anchor would still pass. Here the pre-seal anchor
// certifies MORE rows than survive an accepted mid-chain loss: a restarted
// core that counted it would raise its watermark above the trail and refuse
// the next checkpoint (mutant M20, audit_anchor_read.go: drop the
// "k < len(seals.recs)" skip), and the full walk must stay SEALED.
//
// Offline mutants M20a (anchor_bundle.go: no pre-seal branch) and M20c
// (anchor_dir_verify.go: pre-seal anchor chosen as the newest) are NOT
// separable by this fixture: the offline comparison credits the lost rows the
// seal records, so the pre-seal count is still met. The offline leg below is
// the verdict check only.

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
)

func TestAnchorRead_PreSealAnchorAboveSurvivingCount_NotBroken(t *testing.T) {
	// Not parallel: full verification (see rollback_anchor_dir_test.go).
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := t.TempDir()
		e.core.SetAuditAnchorPublisher(auditanchor.New(dir))
		require.NoError(t, e.core.StartAuditAnchorPublication(e.ctx))
		e.log(20, 0)
		cp, wrote, err := e.core.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		require.True(t, wrote)
		files, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Len(t, files, 1, "test premise: one anchor before the loss")

		// Lose ten rows in the middle; the anchored head row survives.
		minID := e.count("SELECT MIN(id) FROM audit_events")
		e.exec("DELETE FROM audit_events WHERE id BETWEEN ? AND ?", minID+4, minID+13)
		plan, err := e.core.PlanAuditLossAcceptance(e.ctx, core.AuditLossRequest{BrokenIDs: []uint{uint(minID + 14)},
			Operator: "ops", OSUser: "keyorix", Reason: "INC-1", Evidence: sealDiffEvidence})
		require.NoError(t, err)
		_, err = e.core.AcceptAuditLoss(e.ctx, plan)
		require.NoError(t, err)
		surviving := e.count("SELECT COUNT(*) FROM audit_events")
		require.Less(t, surviving, cp.ChainedEvents, "test premise: the pre-seal anchor certifies more rows than survive")

		restarted := e.restartedCoreWithAnchors(dir)
		_, wrote, err = restarted.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err, "a restarted core must not count the pre-seal anchor against the sealed trail")
		require.True(t, wrote)

		full := e.fullVerification(e.restartedCoreWithAnchors(dir))
		require.Equal(t, core.AuditVerifyStatusSealed, full.Status, "%s %s", full.Reason, full.NotProvenReason)

		off := e.verifyDirs(fixedCheckpointKey, dir)
		require.Equal(t, auditverify.VerdictSealed, off.Verdict, "%s (notes %v)", off.Reason, off.AnchorDirNotes)
	})
}
