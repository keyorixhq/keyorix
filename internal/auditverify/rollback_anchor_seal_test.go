package auditverify_test

// REVIEW-5256-DEEP-1 M1: a whole-trail rollback to a copy taken before an
// accepted loss (a seal). Every anchor published after the seal is signed
// under a seal list the restored database does not hold; the readers must
// not drop those silently (the restored trail would read VALID and be
// certified again), but read BROKEN, as accept-loss does (ADR-129 §5.2).

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
)

// sealAfterSnapshot publishes anchor A (10 events), logs 5 more, takes
// snapshot "s", logs 10 more, accepts the loss of one row (the seal) and
// publishes anchor B under the new seal list. The snapshot is newer than A,
// so only B covers the rows written after it.
func (e *truncEnv) sealAfterSnapshot(dir string) {
	e.t.Helper()
	e.core.SetAuditAnchorPublisher(auditanchor.New(dir))
	require.NoError(e.t, e.core.StartAuditAnchorPublication(e.ctx))
	e.log(10, 0)
	_, _, err := e.core.WriteAuditCheckpoint(e.ctx)
	require.NoError(e.t, err)
	e.log(5, 0)
	e.snapshot("s")

	e.log(10, 0)
	maxID := e.count("SELECT MAX(id) FROM audit_events")
	e.exec("DELETE FROM audit_events WHERE id = ?", maxID-3)
	plan, err := e.core.PlanAuditLossAcceptance(e.ctx, core.AuditLossRequest{BrokenIDs: []uint{uint(maxID - 2)},
		Operator: "ops", OSUser: "keyorix", Reason: "INC-1", Evidence: sealDiffEvidence})
	require.NoError(e.t, err)
	_, err = e.core.AcceptAuditLoss(e.ctx, plan)
	require.NoError(e.t, err)
	e.log(20, 0)
	_, wrote, err := e.core.WriteAuditCheckpoint(e.ctx)
	require.NoError(e.t, err)
	require.True(e.t, wrote)
	files, err := os.ReadDir(dir)
	require.NoError(e.t, err)
	require.GreaterOrEqual(e.t, len(files), 2, "test premise: an anchor before the snapshot and one after the seal")
}

func TestRollbackProof_RestoredBeforeSeal_DetectedWithAnchorDir(t *testing.T) {
	// Not parallel: full verification (see rollback_anchor_dir_test.go).
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := t.TempDir()
		e.sealAfterSnapshot(dir)
		e.restoreSnapshot("s")

		restarted := e.restartedCoreWithAnchors(dir)
		full := e.fullVerification(restarted)
		require.Equal(t, core.AuditVerifyStatusBroken, full.Status, "`audit verify --full` on a trail rolled back past a seal: %s %s", full.Reason, full.NotProvenReason)
		require.Contains(t, full.Reason, "seal list this database does not hold")

		inc, err := restarted.VerifyAuditChainIncremental(e.ctx)
		require.NoError(t, err)
		require.Equal(t, core.AuditVerifyStatusBroken, inc.Status, "%s %s", inc.Reason, inc.NotProvenReason)

		_, wrote, err := restarted.WriteAuditCheckpoint(e.ctx)
		require.Error(t, err, "a restarted server must not certify the trail rolled back past a seal")
		require.False(t, wrote)

		off := e.verifyDirs(fixedCheckpointKey, dir)
		require.Equal(t, auditverify.VerdictBroken, off.Verdict, "offline --anchor-dir: %s (notes %v)", off.Reason, off.AnchorDirNotes)
		require.Contains(t, off.Reason, "seal list this database does not hold")
	})
}

// The control: the same directory over the trail as it is (not rolled back).
// The anchor from before the seal authenticates under the empty seal list the
// database still holds as its prefix, the newer one under the full list:
// neither is a rollback.
func TestAnchorRead_PreSealAndPostSealAnchors_NotBroken(t *testing.T) {
	// Not parallel: full verification (see rollback_anchor_dir_test.go).
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := t.TempDir()
		e.sealAfterSnapshot(dir)

		full := e.fullVerification(e.restartedCoreWithAnchors(dir))
		require.Equal(t, core.AuditVerifyStatusSealed, full.Status, "%s %s", full.Reason, full.NotProvenReason)

		off := e.verifyDirs(fixedCheckpointKey, dir)
		require.Equal(t, auditverify.VerdictSealed, off.Verdict, "%s (notes %v)", off.Reason, off.AnchorDirNotes)
	})
}
