package core

// The historic seal bindings (a prefix of the seal list) carry the deployment
// id (DEPLOYBIND-3 item 3): on a trail the start-up mint bound, every artifact
// the server signs is v3, so each site that authenticates or compares an
// artifact under recs[:k] must put the id into that binding. One test per
// site; each fails when its site uses the bare sealBindingOf(recs[:k]).
//
// Every case runs on SQLite and, with KEYORIX_TEST_PG_DSN, on PostgreSQL.

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// boundCertified certifies a deployment (fcCertify) and binds it at a
// start-up (BindAuditDeployment): the newest checkpoint, the mark and the
// witness, when configured, are v3 from here on. It returns the id and the
// mint's checkpoint.
func boundCertified(t *testing.T, e *fcEnv) (string, *models.AuditCheckpoint) {
	t.Helper()
	ctx := context.Background()
	fcCertify(t, e)
	b, err := e.c.BindAuditDeployment(ctx)
	require.NoError(t, err)
	require.True(t, b.Minted, "precondition: the start-up mints (%s)", b.Refused)
	cp, err := e.c.storage.LatestAuditCheckpoint(ctx)
	require.NoError(t, err)
	e.c.auditSealMu.Lock()
	dep := e.c.auditDeploymentID
	e.c.auditSealMu.Unlock()
	require.NotEmpty(t, dep)
	require.True(t, e.c.checkpointSigMatchesUnder(cp, auditSealBinding{DeploymentID: dep}, cp.Signature), "precondition: the mint's checkpoint is v3")
	return dep, cp
}

// lossAnchorOf is an export-checkpoint file of cp naming deployment dep.
func lossAnchorOf(cp *models.AuditCheckpoint, dep string) *AuditLossAnchor {
	return &AuditLossAnchor{Digest: fmt.Sprintf("%064x", cp.ID), ChainedEvents: cp.ChainedEvents, HeadID: cp.HeadID,
		HeadHash: cp.HeadHash, KeyVersion: cp.KeyVersion, Signature: cp.Signature, DeploymentID: dep}
}

// sealedBound: a bound deployment loses row 3 and accepts it; the re-seal's
// checkpoint is v3 under the seal.
func sealedBound(t *testing.T, e *fcEnv) (string, *KeyorixCore) {
	t.Helper()
	dep, _ := boundCertified(t, e)
	sealAccept(t, e.c, sealReq(sealDeleteRow(t, e, e.c, 3)))
	return dep, e.restart()
}

// audit_anchor_read.go auditAnchorSeals: a published anchor exported after a
// seal on a bound trail authenticates under the seal and the id.
func TestHistoricBinding_AnchorReadSealedAnchor(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		_, c := sealedBound(t, e)
		set, err := c.loadAuditSeals(ctx)
		require.NoError(t, err)
		require.Len(t, set.recs, 1)
		cp, err := c.storage.LatestAuditCheckpoint(ctx)
		require.NoError(t, err)
		a := c.auditAnchorOf(cp)
		assert.Equal(t, 1, c.auditAnchorSeals(&a, set.recs), "the re-seal's anchor counts under the seal")
	})
}

// audit_seal_accept_anchors.go auditLossDirAnchors: an anchor directory file
// exported after the binding authenticates (before, the plan refused it as
// "authenticates under none of the seal lists").
func TestHistoricBinding_AcceptLossAnchorDir(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		dep, cp := boundCertified(t, e)
		req := sealReq(sealDeleteRow(t, e, e.c, 3))
		req.AnchorDirs = []AuditAnchorDir{{Path: "anchors", Files: []AuditAnchorFile{{Path: "anchors/mint.json", Anchor: lossAnchorOf(cp, dep)}}}}
		plan, err := e.c.PlanAuditLossAcceptance(context.Background(), req)
		require.NoError(t, err)
		require.Len(t, plan.AnchorDirs, 1)
		assert.Equal(t, 1, plan.AnchorDirs[0].Counting, "the v3 anchor counts under the current seal list")

		other := sealReq(req.BrokenIDs...)
		other.AnchorDirs = []AuditAnchorDir{{Path: "anchors", Files: []AuditAnchorFile{{Path: "anchors/other.json", Anchor: lossAnchorOf(cp, "0123456789abcdef0123456789abcdef")}}}}
		sealRefused(t, e.c, other, "authenticates under none of the seal lists")
	})
}

// audit_seal_key_change.go auditKeyTransitionSealingFor: after a seal on a
// bound trail the newest checkpoint and the mark are named under the seal.
func TestHistoricBinding_KeyTransitionNamesV3Artifacts(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		_, c := sealedBound(t, e)
		s, err := c.auditKeyTransitionSealingFor(ctx, nil)
		require.NoError(t, err)
		require.NotNil(t, s, "the seal's artifacts are named")
		cp, err := c.storage.LatestAuditCheckpoint(ctx)
		require.NoError(t, err)
		assert.Contains(t, s.Under, auditCheckpointDigest(cp))
		hw, ok, err := c.storage.GetSystemMetadata(ctx, auditHighWaterKey)
		require.NoError(t, err)
		require.True(t, ok)
		assert.Contains(t, s.Under, auditDigest(hw))
	})
}

// audit_seal_accept_pins.go auditLossPins: the mint's checkpoint (v3) is a
// pin, as are the checkpoints from before the binding.
func TestHistoricBinding_LossPinsIncludeV3Checkpoints(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		_, cp := boundCertified(t, e)
		set, err := e.c.loadAuditSeals(ctx)
		require.NoError(t, err)
		pins, err := e.c.auditLossPins(ctx, &auditLossFindings{seals: set, state: &auditVerifyState{}}, &AuditLossPlan{})
		require.NoError(t, err)
		var sources []string
		for _, p := range pins {
			sources = append(sources, p.Source)
		}
		assert.Contains(t, sources, fmt.Sprintf("signed checkpoint #%d", cp.ID), "the v3 checkpoint")
		assert.Contains(t, sources, fmt.Sprintf("signed checkpoint #%d", cp.ID-1), "a checkpoint from before the binding")
	})
}

// audit_seal_accept.go auditLossSealedCertifications: completing an
// acceptance stopped after its record counts the v3 checkpoint and mark
// written under the seal list before it.
func TestHistoricBinding_ResumeCountsV3Certifications(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		boundCertified(t, e)
		plan, err := e.c.PlanAuditLossAcceptance(ctx, sealReq(sealDeleteRow(t, e, e.c, 3)))
		require.NoError(t, err)
		crash := errors.New("crash")
		e.c.auditSealHook = func(s string) error {
			if s == "event" {
				return crash
			}
			return nil
		}
		_, err = e.c.AcceptAuditLoss(ctx, plan)
		require.ErrorIs(t, err, crash)
		c := e.restart()
		sealAccept(t, c, sealReq())
		assertSealed(t, e, e.restart(), 1)
	})
}

// audit_seal_accept.go auditLossWitness: on a bound SQLite install the
// witness the mint wrote (v3, under no seal) is the plan's witness, not a
// rollback.
func TestHistoricBinding_LossPlanReadsV3Witness(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		w := filepath.Join(t.TempDir(), ".audit-highwater-witness")
		withWitness(e.c, w)
		_, cp := boundCertified(t, e)
		plan, err := e.c.PlanAuditLossAcceptance(context.Background(), sealReq(sealDeleteRow(t, e, e.c, 3)))
		require.NoError(t, err)
		require.NotNil(t, plan.Witness)
		assert.Equal(t, cp.ChainedEvents, plan.Witness.Events)
	})
}

// audit_seal_accept.go auditLossAnchor: an export-checkpoint file exported
// after the binding authenticates; one naming another deployment does not.
func TestHistoricBinding_LossAnchorFileV3(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		dep, cp := boundCertified(t, e)
		req := sealReq(sealDeleteRow(t, e, e.c, 3))
		req.Anchor = lossAnchorOf(cp, dep)
		plan, err := e.c.PlanAuditLossAcceptance(context.Background(), req)
		require.NoError(t, err)
		require.NotNil(t, plan.Anchor)
		assert.True(t, plan.Anchor.Verified)

		req.Anchor = lossAnchorOf(cp, "0123456789abcdef0123456789abcdef")
		sealRefused(t, e.c, req, "does not authenticate under the current checkpoint key")
	})
}

// audit_seal_accept.go, the record write's witness check: a full acceptance
// on a bound SQLite install lowers the v3 witness the plan named.
func TestHistoricBinding_AcceptLowersV3Witness(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		w := filepath.Join(t.TempDir(), ".audit-highwater-witness")
		withWitness(e.c, w)
		boundCertified(t, e)
		sealAccept(t, e.c, sealReq(sealDeleteRow(t, e, e.c, 3)))
		_, b, _, parsed := parseAuditHighWaterSealed(readWitnessFile(t, w))
		require.True(t, parsed)
		assert.Equal(t, 1, b.N, "the witness is re-written under the seal")
		assert.NotEmpty(t, b.DeploymentID)
	})
}

// audit_seal_accept.go resealAuditCheckpoint: completing an acceptance
// stopped after its record (the witness still v3 under the list before the
// seal) re-seals and lowers it.
func TestHistoricBinding_ResealLowersV3Witness(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		w := filepath.Join(t.TempDir(), ".audit-highwater-witness")
		withWitness(e.c, w)
		boundCertified(t, e)
		plan, err := e.c.PlanAuditLossAcceptance(ctx, sealReq(sealDeleteRow(t, e, e.c, 3)))
		require.NoError(t, err)
		crash := errors.New("crash")
		e.c.auditSealHook = func(s string) error {
			if s == "record" {
				return crash
			}
			return nil
		}
		_, err = e.c.AcceptAuditLoss(ctx, plan)
		require.ErrorIs(t, err, crash)
		_, b, _, parsed := parseAuditHighWaterSealed(readWitnessFile(t, w))
		require.True(t, parsed)
		require.Equal(t, 0, b.N, "precondition: the witness is still under the list before the seal")

		sealAccept(t, withWitness(e.restart(), w), sealReq())
		_, b, _, parsed = parseAuditHighWaterSealed(readWitnessFile(t, w))
		require.True(t, parsed)
		assert.Equal(t, 1, b.N, "the re-seal re-writes the witness under the seal")
	})
}
