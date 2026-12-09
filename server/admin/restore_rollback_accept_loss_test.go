package admin

// ADR-129 §6 test 11 (§5.4, finding 129-C8): a deliberate rollback restore
// (--allow-rollback) of an archive behind the configured anchor directory
// leaves the anchors; a server started with the directory then reads BROKEN
// and refuses to checkpoint until `accept-loss`, naming the anchor's head,
// accepts the loss; after that the chain reads SEALED. Real backup, real
// restore, real accept-loss, SQLite and PostgreSQL (KEYORIX_TEST_PG_DSN).
//
// Not t.Parallel(): package-level cobra flag vars and chdir.

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
)

// startDst opens the restored target the way a server starts on it: the
// checkpoint key, incremental verification, the watermark seed, then the anchor directory and
// StartAuditAnchorPublication (wireAuditAnchorPublication).
func (e *raEnv) startDst(t *testing.T, cfg *config.Config, keyVersion string) (*core.KeyorixCore, corestorage.Storage) {
	t.Helper()
	chdirTest(t, e.dstDir)
	st, err := createStorageClosedAtCleanup(t, cfg)
	require.NoError(t, err)
	c := core.NewKeyorixCore(st)
	c.SetAuditCheckpointKey(e.ckptKey, keyVersion)
	c.SetAuditIncrementalVerification(time.Minute, 4)
	c.SeedAuditWatermark(context.Background())
	c.SetAuditAnchorPublisher(auditanchor.New(cfg.Audit.AnchorPublication.Dir))
	require.NoError(t, c.StartAuditAnchorPublication(context.Background()))
	return c, st
}

// fullAuditVerification runs what `audit verify --full` runs and returns
// its report.
func fullAuditVerification(t *testing.T, c *core.KeyorixCore) *core.AuditVerifyReport {
	t.Helper()
	ctx := context.Background()
	id, _, err := c.StartAuditFullVerification(ctx)
	require.NoError(t, err)
	deadline := time.Now().Add(30 * time.Second)
	for {
		job, err := c.AuditFullVerificationJob(ctx, id)
		require.NoError(t, err)
		if job.State != core.AuditVerifyJobRunning {
			require.NotNil(t, job.Result, "full verification ended without a report: %s %s", job.State, job.Error)
			return job.Result
		}
		require.True(t, time.Now().Before(deadline), "full verification did not finish")
		time.Sleep(10 * time.Millisecond)
	}
}

// archiveTenThenAnchorThirty is archiveTenThenAnchorThirteen with 21 events
// beyond the archive: more than the restore (admin.restore_completed,
// admin.restore_rollback_override) and a server start write, so the ids the
// anchor certifies past the archive are still vacant when accept-loss runs.
func (e *raEnv) archiveTenThenAnchorThirty(t *testing.T, dir string) (archive, anchor string, head uint) {
	t.Helper()
	e.events(t, 10)
	require.Equal(t, int64(10), e.checkpoint(t).ChainedEvents)
	archive = e.backup(t)
	e.events(t, 20) // admin.backup_created is the 21st
	cp := e.checkpoint(t)
	require.Equal(t, int64(31), cp.ChainedEvents, "precondition: the anchor certifies 21 events beyond the archive")
	return archive, e.anchor(t, cp, dir, "anchor-31.json"), cp.HeadID
}

func TestRollbackRestore_ServerReadsBrokenUntilAcceptLoss(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		ctx := context.Background()
		dir := t.TempDir()
		archive, anchor, head := e.archiveTenThenAnchorThirty(t, dir)
		keyVersion := e.keyVersion(t)
		configureAnchorDir(t, e.dstCfgPath, dir)
		anchorsBefore := anchorDirSnapshot(t, dir)

		restoreAllowRollback = true
		t.Cleanup(func() { restoreAllowRollback = false })
		out, err := e.restore(t, archive)
		require.NoError(t, err, "output:\n%s", out)
		assert.Contains(t, out, "the anchors in "+dir+" certify 21 events beyond this archive")
		assert.Equal(t, anchorsBefore, anchorDirSnapshot(t, dir), "--allow-rollback leaves the anchors")

		// Server start: BROKEN (truncated below the anchor), checkpoints refused.
		cfg, err := config.Load(e.dstCfgPath)
		require.NoError(t, err)
		c, st := e.startDst(t, cfg, keyVersion)
		inc, err := c.VerifyAuditChainIncremental(ctx)
		require.NoError(t, err)
		require.Equal(t, core.AuditVerifyStatusBroken, inc.Status, "a server started after a rollback restore must not read %s: %s %s", inc.Status, inc.Reason, inc.NotProvenReason)
		assert.Contains(t, inc.Reason, "high-water")
		_, wrote, err := c.WriteAuditCheckpointIncremental(ctx)
		require.Error(t, err, "a server must not certify the rolled-back trail")
		require.False(t, wrote)
		closeTestStorage(st)

		// accept-loss with the configured directory and no --anchor-dir,
		// naming the anchor's head: the anchor measures the loss.
		resetAcceptLossFlags(t)
		acceptLossFlags(head)
		acceptLossConfirm = true
		chdirTest(t, e.dstDir)
		st2, err := createStorageClosedAtCleanup(t, cfg)
		require.NoError(t, err)
		req, err := acceptLossRequest()
		require.NoError(t, err)
		out, err = captureStdout(t, func() error { return acceptLoss(ctx, cfg, st2, e.ckptKey, keyVersion, req) })
		require.NoError(t, err, "accept-loss naming the anchor head; output:\n%s", out)
		assert.Contains(t, out, "(anchor file "+anchor+")")
		assert.Contains(t, out, "Accepted: seal #1")
		closeTestStorage(st2)

		c, _ = e.startDst(t, cfg, keyVersion)
		full := fullAuditVerification(t, c)
		require.Equal(t, core.AuditVerifyStatusSealed, full.Status, "after the accepted loss: %s %s", full.Reason, full.NotProvenReason)
	})
}

// The edge of §5.4 measured on this tree (LEFTOVER, not a fix here): when
// the rows written after the restore reach the anchor's head id, the head is
// occupied by another row, every reader says "certified head was rewritten"
// (never VALID), and accept-loss refuses. The state is
// fail-closed; this test pins it so a change to it is seen.
func TestRollbackRestore_AnchorHeadIDReused_ReadsBrokenAndAcceptLossRefuses(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		ctx := context.Background()
		dir := t.TempDir()
		archive, _ := e.archiveTenThenAnchorThirteen(t, dir)
		keyVersion := e.keyVersion(t)
		configureAnchorDir(t, e.dstCfgPath, dir)
		restoreAllowRollback = true
		t.Cleanup(func() { restoreAllowRollback = false })
		out, err := e.restore(t, archive)
		require.NoError(t, err, "output:\n%s", out)

		cfg, err := config.Load(e.dstCfgPath)
		require.NoError(t, err)
		c, st := e.startDst(t, cfg, keyVersion)
		full := fullAuditVerification(t, c)
		require.Equal(t, core.AuditVerifyStatusBroken, full.Status, "%s %s", full.Reason, full.NotProvenReason)
		require.Contains(t, full.Reason, "certified head was rewritten")
		closeTestStorage(st)

		resetAcceptLossFlags(t)
		acceptLossFlags(13)
		acceptLossConfirm = true
		chdirTest(t, e.dstDir)
		st2, err := createStorageClosedAtCleanup(t, cfg)
		require.NoError(t, err)
		req, err := acceptLossRequest()
		require.NoError(t, err)
		_, err = captureStdout(t, func() error { return acceptLoss(ctx, cfg, st2, e.ckptKey, keyVersion, req) })
		require.ErrorIs(t, err, core.ErrAuditLossRefused, "the head id is held by another row: refused (SQLite: a modified row; PostgreSQL: not the head the anchor certified)")
	})
}
