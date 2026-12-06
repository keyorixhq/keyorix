// audit_seal_anchor_dir_test.go — accept-loss with anchor directories
// (ADR-129 §5.1, §5.2; audit_seal_accept_anchors.go) in the cases the command
// tests in server/admin do not reach: a resumed acceptance, whose sealed
// certifications an anchor under the current seal list joins as the host
// witness does, and an anchor exported before an earlier accepted loss, which
// is reported and never a reference for a new loss.
//
// Every case runs on SQLite and, with KEYORIX_TEST_PG_DSN, on PostgreSQL; no
// witness file is configured, as on PostgreSQL.
package core

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// dirOfLatestCheckpoint is an anchor directory holding the newest checkpoint
// as one export-checkpoint file (internal/core takes the files parsed).
func dirOfLatestCheckpoint(t *testing.T, c *KeyorixCore, dir string) AuditAnchorDir {
	t.Helper()
	cp, err := c.storage.LatestAuditCheckpoint(context.Background())
	require.NoError(t, err)
	require.NotNil(t, cp)
	return AuditAnchorDir{Path: dir, Files: []AuditAnchorFile{anchorFileOf(filepath.Join(dir, "anchor.json"), *cp)}}
}

// anchorFileOf is one export-checkpoint file of checkpoint cp, parsed.
func anchorFileOf(path string, cp models.AuditCheckpoint) AuditAnchorFile {
	return AuditAnchorFile{Path: path, Anchor: &AuditLossAnchor{
		Digest: strings.Repeat("d", 64), ChainedEvents: cp.ChainedEvents, HeadID: cp.HeadID, HeadHash: cp.HeadHash,
		KeyVersion: cp.KeyVersion, Signature: cp.Signature}}
}

// Every authenticated directory anchor is a pin, not only the newest. Rows
// 1..K are rewritten and rehashed and row K+1 deleted, so the break reads as a
// loss; the metadata that pinned K inside the database (the first checkpoint
// row, the verification state) is rolled back with them, as on PostgreSQL.
// Without the directory the plan seals 1..K as unpinned; with an anchor
// exported from the first checkpoint it must refuse the rewrite, though a
// newer anchor past the gap is the reference.
func TestAuditSeal_DirAnchorPinsRewrittenPrefix(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		fcCertify(t, e)
		var cps []models.AuditCheckpoint
		require.NoError(t, e.db.Order("id ASC").Find(&cps).Error)
		require.GreaterOrEqual(t, len(cps), 2, "precondition: an older checkpoint and a latest one")
		first, latest := cps[0], cps[len(cps)-1]
		k := first.HeadID
		require.Greater(t, latest.HeadID, k+2, "precondition: the latest checkpoint pins a head past the gap")
		dir := AuditAnchorDir{Path: "/anchors/a", Files: []AuditAnchorFile{
			anchorFileOf("/anchors/a/old.json", first), anchorFileOf("/anchors/a/new.json", latest)}}

		require.NoError(t, e.db.Delete(&models.AuditCheckpoint{}, first.ID).Error)
		fcDeleteState(t, e.db)
		rehashFrom(t, e.db, 1, k)
		resume := sealDeleteRow(t, e, e.c, k+1)

		plan, err := e.restart().PlanAuditLossAcceptance(ctx, sealReq(resume))
		require.NoError(t, err, "precondition: without the directory nothing in the database pins 1..K")
		require.Equal(t, []AuditSealSpan{{FromID: 1, ThroughID: k}}, plan.Unpinned)

		req := sealReq(resume)
		req.AnchorDirs = []AuditAnchorDir{dir}
		sealRefused(t, e.restart(), req, "anchor file /anchors/a/old.json certified")
	})
}

// The resume shape of TestAuditSeal_ResumeRefusesRollbackBelowWitness with
// no witness file: the tail certified after a completed seal is cut and the
// metadata put back to a copy from before the acceptance, so the database
// reads as an acceptance stopped after its checkpoint. Without a directory
// the re-run would complete it over the cut; an anchor exported after the
// seal still certifies the cut rows, and the re-run refuses, naming it.
func TestAuditSeal_ResumeRefusesRollbackBelowDirAnchor(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		fcCertify(t, e)
		resume := sealDeleteRow(t, e, e.c, 3)
		hwCopy, ok, err := e.c.storage.GetSystemMetadata(ctx, auditHighWaterKey)
		require.NoError(t, err)
		require.True(t, ok)
		stCopy := fcStateValue(t, e.db)

		sealAccept(t, e.c, sealReq(resume))
		c := e.restart()
		assertSealed(t, e, c, 1)
		reseal, err := c.storage.LatestAuditCheckpoint(ctx)
		require.NoError(t, err)
		for range 4 {
			fcTick(t, e, c)
		}
		cp, err := c.storage.LatestAuditCheckpoint(ctx)
		require.NoError(t, err)
		require.Greater(t, cp.ID, reseal.ID, "precondition: certified activity after the seal")
		dir := dirOfLatestCheckpoint(t, c, "/anchors/replica-a")

		require.NoError(t, e.db.Exec("DELETE FROM audit_events WHERE id >= ?", cp.HeadID-2).Error)
		require.NoError(t, e.db.Where("id > ?", reseal.ID).Delete(&models.AuditCheckpoint{}).Error)
		require.NoError(t, e.db.Model(&models.SystemMetadata{}).Where(&models.SystemMetadata{Key: auditHighWaterKey}).Update("value", hwCopy).Error)
		fcSetStateValue(t, e.db, stCopy)
		good := sealsValue(t, e.db)

		plan, err := e.restart().PlanAuditLossAcceptance(ctx, sealReq())
		require.NoError(t, err, "precondition: without the directory the rollback reads as an unfinished acceptance")
		require.True(t, plan.Resume)

		req := sealReq()
		req.AnchorDirs = []AuditAnchorDir{dir}
		sealRefused(t, e.restart(), req, "anchor file /anchors/replica-a/anchor.json certifies")
		assert.Equal(t, good, sealsValue(t, e.db), "nothing is written")
	})
}

// An anchor exported before an earlier accepted loss authenticates under
// that earlier seal list: it is reported as such and is not a reference for
// a new loss (the seal that followed it already measured against it).
func TestAuditSeal_DirAnchorBeforeEarlierSealNotCounted(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		fcCertify(t, e)
		dir := dirOfLatestCheckpoint(t, e.c, "/anchors/old")
		resume := sealDeleteRow(t, e, e.c, 3)
		sealAccept(t, e.c, sealReq(resume))
		c := e.restart()
		for range 4 {
			fcTick(t, e, c)
		}
		resume2 := sealDeleteRow(t, e, c, 7)

		req := sealReq(resume2)
		req.AnchorDirs = []AuditAnchorDir{dir}
		plan, err := e.restart().PlanAuditLossAcceptance(ctx, req)
		require.NoError(t, err)
		require.Len(t, plan.AnchorDirs, 1)
		assert.Equal(t, 0, plan.AnchorDirs[0].Counting)
		assert.Equal(t, 1, plan.AnchorDirs[0].PreSeal)
		assert.Nil(t, plan.AnchorRef)
		require.NotNil(t, plan.Before)
		assert.NotContains(t, plan.Before.Source, "anchor file")
		assert.Contains(t, strings.Join(plan.Describe(), "\n"), "1 from before an earlier accepted loss (not counted)")
	})
}
