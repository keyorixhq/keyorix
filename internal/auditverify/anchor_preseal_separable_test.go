package auditverify_test

// AUDIT-VERIFY-GAPS-1 (L-2): anchor_preseal_above_count_test.go says the
// offline mutants M20a (anchor_bundle.go: no pre-seal branch, so a pre-seal
// anchor is compared like a current one) and M20c (anchor_dir_verify.go: the
// pre-seal anchor is taken as the newest of a directory) are not separable by
// ITS fixture, because there the pre-seal anchor's count is credited by the
// seal records and its head row survives. They ARE separable, by two other
// fixtures, one each, and the two are not equivalent to one another:
//
//   - M20a: a pre-seal anchor whose HEAD ROW is one of the rows the seal
//     accepted as lost. Real code: the head is covered by the seal (sealsCover),
//     the verdict is SEALED. Without the pre-seal branch the head is looked up
//     like a current anchor's and is "missing from this database": BROKEN.
//     (The directory holds one anchor, so M20c cannot change this verdict.)
//   - M20c: a directory with a pre-seal anchor P (more certified events) and a
//     post-seal anchor Q (fewer events, more seals), then a tail truncation
//     below Q that leaves P's count met, with the signed trace erased so that
//     Q is the only evidence. HighWaterOrder puts Q first (seals before count);
//     choosing P instead is what M20c does, and P alone does not see the
//     truncation: the second leg is that verdict, run with a directory that
//     holds only P. (M20a leaves this verdict alone: Q is a current anchor and
//     takes no pre-seal branch.)
//
// The mutants themselves are not run here: this session may not edit
// production code, and redproof.sh cannot express a mutant. The legs below pin
// the real verdicts and, for M20c, the verdict the mutant's choice would give.

import (
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
)

func TestAnchorRead_PreSealAnchorHeadAcceptedAsLost_Sealed(t *testing.T) {
	// Not parallel: full verification (see rollback_anchor_dir_test.go).
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.log(20, 0)
		cp, wrote, err := e.core.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		require.True(t, wrote)
		anchor := e.anchorBundle() // exported and held off the host
		// A newer checkpoint, so the loss of the anchored head is acceptable
		// (the core refuses to accept the loss of the newest certified head).
		e.log(10, 0)
		_, wrote, err = e.core.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		require.True(t, wrote)

		// The anchored head row and the five rows before it are lost.
		head := int64(cp.HeadID)
		e.exec("DELETE FROM audit_events WHERE id BETWEEN ? AND ?", head-5, head)
		require.Zero(t, e.count(fmt.Sprintf("SELECT COUNT(*) FROM audit_events WHERE id = %d", head)), "test premise: the anchored head row is gone")
		plan, err := e.core.PlanAuditLossAcceptance(e.ctx, core.AuditLossRequest{BrokenIDs: []uint{uint(head + 1)},
			Operator: "ops", OSUser: "keyorix", Reason: "INC-1", Evidence: sealDiffEvidence})
		require.NoError(t, err)
		_, err = e.core.AcceptAuditLoss(e.ctx, plan)
		require.NoError(t, err)

		off := e.verify(fixedCheckpointKey, anchor)
		require.Equal(t, auditverify.VerdictSealed, off.Verdict,
			"a pre-seal anchor whose head the seal accepted as lost is covered: %s", off.Reason)
	})
}

func TestAnchorDir_PreSealAnchorMoreEventsDoesNotHidePostSealTruncation_Broken(t *testing.T) {
	// Not parallel: full verification (see rollback_anchor_dir_test.go).
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir, onlyP := t.TempDir(), t.TempDir()
		e.core.SetAuditAnchorPublisher(auditanchor.New(dir))
		require.NoError(t, e.core.StartAuditAnchorPublication(e.ctx))
		e.log(20, 0)
		_, wrote, err := e.core.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		require.True(t, wrote)
		pre, err := auditverify.ReadAnchorDir(dir)
		require.NoError(t, err)
		require.Len(t, pre.Files, 1, "test premise: P is the one anchor before the loss")
		_, err = auditverify.PublishAnchorFile(onlyP, pre.Files[0].Bundle)
		require.NoError(t, err)

		minID := e.count("SELECT MIN(id) FROM audit_events")
		e.exec("DELETE FROM audit_events WHERE id BETWEEN ? AND ?", minID+4, minID+13)
		plan, err := e.core.PlanAuditLossAcceptance(e.ctx, core.AuditLossRequest{BrokenIDs: []uint{uint(minID + 14)},
			Operator: "ops", OSUser: "keyorix", Reason: "INC-1", Evidence: sealDiffEvidence})
		require.NoError(t, err)
		_, err = e.core.AcceptAuditLoss(e.ctx, plan)
		require.NoError(t, err)
		restarted := e.restartedCoreWithAnchors(dir)
		e.log(5, 0)
		q, wrote, err := restarted.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		require.True(t, wrote)
		files, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.GreaterOrEqual(t, len(files), 2, "test premise: P and a post-seal anchor Q")
		require.Less(t, q.ChainedEvents, pre.Files[0].Bundle.ChainedEvents, "test premise: Q certifies fewer events than P")

		// The control: everything intact, both directories read SEALED.
		require.Equal(t, auditverify.VerdictSealed, e.verifyDirs(fixedCheckpointKey, dir).Verdict)

		// Tail truncation below Q, with the signed trace erased: Q is the only evidence.
		e.exec("DELETE FROM audit_events WHERE id > (SELECT MAX(id) FROM audit_events) - 3")
		e.eraseAllCheckpoints()
		e.eraseHighWater()
		e.eraseStateRow()

		requireBroken(t, e.verifyDirs(fixedCheckpointKey, dir), classExternalAnchor)
		// What choosing P (M20c) would read: P's count is still met.
		pOnly := e.verifyDirs(fixedCheckpointKey, onlyP)
		require.Equal(t, auditverify.VerdictSealed, pOnly.Verdict,
			"test premise: P alone does not see the truncation, so only the choice of Q does: %s", pOnly.Reason)
	})
}
