package auditverify_test

// D1 of FABLE-INFOSEC-AUDIT-1 (test B of the review): the whole trail is
// restored to an older, self-consistent copy, and the only anchor that
// certifies past the rollback point was published under another checkpoint
// key version (a key change happened after the snapshot). The server cannot
// authenticate that file, but it must not read the trail as valid either:
// the anchor's head row is missing, or back with another hash, so the
// restarted server reads not_proven. A control keeps the trail as it is and
// must read valid, so the check cannot go vacuous.
//
// Not parallel: a full verification takes the cross-replica advisory lock,
// which is database-wide on PostgreSQL (see rollback_anchor_dir_test.go).

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
)

// foreignEpochAnchorStatus publishes the anchor from before the rollback
// point under the current key and both under key version "v2", lets mutate change the trail, then returns the incremental status of
// a restarted server after a completed full verification (before it the
// pending-first-walk not_proven masks the anchor verdict).
func foreignEpochAnchorStatus(t *testing.T, e *truncEnv, mutate func()) *core.AuditVerifyReport {
	t.Helper()
	dir := t.TempDir()
	before, after := e.rollbackChain()
	_, err := auditverify.PublishAnchorFile(dir, before)
	require.NoError(t, err)
	// Both under "v2": only the newest per key version is checked, so the
	// older one (whose head survives the rollback) must not hide it.
	for _, a := range []*auditverify.ExternalAnchorBundle{before, after} {
		b := *a
		b.KeyVersion = "v2"
		b.Signature = auditverify.SignCheckpoint(&auditverify.Checkpoint{ChainedEvents: b.ChainedEvents, HeadID: b.HeadID, HeadHash: b.HeadHash, KeyVersion: b.KeyVersion},
			[]byte(strings.Repeat("n", 32)))
		_, err = auditverify.PublishAnchorFile(dir, &b)
		require.NoError(t, err)
	}
	mutate()

	c := e.restartedCoreWithAnchors(dir)
	full := e.fullVerification(c)
	r, err := c.VerifyAuditChainIncremental(e.ctx)
	require.NoError(t, err)
	if r.Status == core.AuditVerifyStatusValid {
		require.Equal(t, core.AuditVerifyStatusValid, full.Status, "the full walk and the incremental check disagree: %s %s", full.Reason, full.NotProvenReason)
	} else {
		require.NotEqual(t, core.AuditVerifyStatusValid, full.Status, "the full walk read valid what the incremental check did not")
	}
	return r
}

func TestAnchorRead_ForeignEpochAnchor_TrailIntact_Valid(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		r := foreignEpochAnchorStatus(t, e, func() {})
		require.Equal(t, core.AuditVerifyStatusValid, r.Status, "%s %s", r.Reason, r.NotProvenReason)
	})
}

func TestAnchorRead_ForeignEpochAnchor_RolledBackTrail_NotProven(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		r := foreignEpochAnchorStatus(t, e, func() { e.restoreSnapshot("s") })
		require.Equal(t, core.AuditVerifyStatusNotProven, r.Status, "%s %s", r.Reason, r.NotProvenReason)
		require.Contains(t, r.NotProvenReason, `signed under the earlier key version "v2"`)
		require.Contains(t, r.NotProvenReason, "which the database does not hold")
	})
}

func TestAnchorRead_ForeignEpochAnchor_RolledBackAndReplayed_NotProven(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		r := foreignEpochAnchorStatus(t, e, func() {
			e.restoreSnapshot("s")
			e.log(15, 0)
		})
		require.Equal(t, core.AuditVerifyStatusNotProven, r.Status, "%s %s", r.Reason, r.NotProvenReason)
		require.Contains(t, r.NotProvenReason, "with another hash than the database holds")
	})
}

// plantForeignEpochAnchor writes an anchor under key version "v2" naming
// headID, a row the database no longer holds.
func plantForeignEpochAnchor(t *testing.T, dir string, headID uint64) {
	t.Helper()
	b := auditverify.ExternalAnchorBundle{ChainedEvents: int64(headID), HeadID: headID, HeadHash: strings.Repeat("ab", 32), KeyVersion: "v2"}
	b.Signature = auditverify.SignCheckpoint(&auditverify.Checkpoint{ChainedEvents: b.ChainedEvents, HeadID: b.HeadID, HeadHash: b.HeadHash, KeyVersion: b.KeyVersion},
		[]byte(strings.Repeat("n", 32)))
	_, err := auditverify.PublishAnchorFile(dir, &b)
	require.NoError(t, err)
}

// A missing head row is not a rollback when the trail itself accounts for it:
// removed by a signed retention purge, or lost in an accepted (sealed) loss.
// Both read as the trail is (valid, sealed), so the not_proven above comes from the missing row, not
// from any foreign file.
func TestAnchorRead_ForeignEpochAnchor_HeadPurgedByRetention_Valid(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := t.TempDir()
		e.core.SetAuditAnchorPublisher(auditanchor.New(dir))
		require.NoError(t, e.core.StartAuditAnchorPublication(e.ctx))
		e.purgedChain()
		_, wrote, err := e.core.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		require.True(t, wrote)
		plantForeignEpochAnchor(t, dir, 3)

		c := e.restartedCoreWithAnchors(dir)
		full := e.fullVerification(c)
		require.Equal(t, core.AuditVerifyStatusValid, full.Status, "%s %s", full.Reason, full.NotProvenReason)
	})
}

func TestAnchorRead_ForeignEpochAnchor_HeadLostInAcceptedLoss_Sealed(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := t.TempDir()
		e.core.SetAuditAnchorPublisher(auditanchor.New(dir))
		require.NoError(t, e.core.StartAuditAnchorPublication(e.ctx))
		e.log(10, time.Hour)
		_, _, err := e.core.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		e.log(5, 0)
		maxID := e.count("SELECT MAX(id) FROM audit_events")
		e.exec("DELETE FROM audit_events WHERE id = ?", maxID-3)
		plan, err := e.core.PlanAuditLossAcceptance(e.ctx, core.AuditLossRequest{BrokenIDs: []uint{uint(maxID - 2)},
			Operator: "ops", OSUser: "keyorix", Reason: "INC-1", Evidence: sealDiffEvidence})
		require.NoError(t, err)
		_, err = e.core.AcceptAuditLoss(e.ctx, plan)
		require.NoError(t, err)
		e.log(3, 0)
		_, wrote, err := e.core.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		require.True(t, wrote)
		plantForeignEpochAnchor(t, dir, uint64(maxID-3))

		c := e.restartedCoreWithAnchors(dir)
		full := e.fullVerification(c)
		require.Equal(t, core.AuditVerifyStatusSealed, full.Status, "%s %s", full.Reason, full.NotProvenReason)
	})
}

func TestAnchorRead_ForeignEpochAnchor_HeadLostInAcceptedTruncation_Sealed(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := t.TempDir()
		e.core.SetAuditAnchorPublisher(auditanchor.New(dir))
		require.NoError(t, e.core.StartAuditAnchorPublication(e.ctx))
		e.log(10, time.Hour)
		cp, _, err := e.core.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		head := int64(cp.HeadID)
		e.exec("DELETE FROM audit_events WHERE id >= ?", head-1)
		plan, err := e.core.PlanAuditLossAcceptance(e.ctx, core.AuditLossRequest{BrokenIDs: []uint{uint(head)},
			Operator: "ops", OSUser: "keyorix", Reason: "INC-1", Evidence: sealDiffEvidence})
		require.NoError(t, err)
		_, err = e.core.AcceptAuditLoss(e.ctx, plan)
		require.NoError(t, err)
		e.log(3, 0)
		_, wrote, err := e.core.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		require.True(t, wrote)
		plantForeignEpochAnchor(t, dir, uint64(head-1))

		c := e.restartedCoreWithAnchors(dir)
		full := e.fullVerification(c)
		require.Equal(t, core.AuditVerifyStatusSealed, full.Status, "%s %s", full.Reason, full.NotProvenReason)
	})
}
