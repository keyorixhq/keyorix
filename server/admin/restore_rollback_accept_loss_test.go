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
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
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

// ADR-129 §5.4 when the restore and the server start write more rows than
// the anchor certifies beyond the archive (3 here; the restore alone writes
// 2): `--allow-rollback` moves the audit_events id past the anchor's head,
// so the lost ids #11..#13 stay vacant, no later row takes #13, and
// accept-loss seals exactly the 3 lost events. Before the fix the restore's
// own rows took #11 and #12 and the server start took #13: every reader then
// said "certified head was rewritten" and accept-loss refused.
func TestRollbackRestore_AnchorHeadIDKeptVacant_AcceptLossSealsExactLoss(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		ctx := context.Background()
		dir := t.TempDir()
		archive, anchor := e.archiveTenThenAnchorThirteen(t, dir)
		keyVersion := e.keyVersion(t)
		configureAnchorDir(t, e.dstCfgPath, dir)
		restoreAllowRollback = true
		t.Cleanup(func() { restoreAllowRollback = false })
		out, err := e.restore(t, archive)
		require.NoError(t, err, "output:\n%s", out)

		cfg, err := config.Load(e.dstCfgPath)
		require.NoError(t, err)
		c, st := e.startDst(t, cfg, keyVersion)
		ok := true
		for range 3 { // with the restore's 2 rows, more than the 3 lost ids: without the floor one would take #13
			require.NoError(t, st.LogAuditEvent(ctx, &models.AuditEvent{EventType: "secret.read",
				Description: "written after the rollback restore", Success: &ok, EventTime: time.Now().UTC()}))
		}
		head := anchorHeadID(t, anchor)
		var inLostRange int64
		require.NoError(t, e.rawDB(t, e.dstCfgPath).Raw("SELECT COUNT(*) FROM audit_events WHERE id BETWEEN ? AND ?", head-2, head).Scan(&inLostRange).Error)
		require.Zero(t, inLostRange, "audit events #%d..#%d are the lost range and must stay vacant after --allow-rollback", head-2, head)
		full := fullAuditVerification(t, c)
		require.Equal(t, core.AuditVerifyStatusBroken, full.Status, "%s %s", full.Reason, full.NotProvenReason)
		require.NotContains(t, full.Reason, "certified head was rewritten")
		require.Contains(t, full.Reason, "is missing")
		closeTestStorage(st)

		resetAcceptLossFlags(t)
		acceptLossFlags(head)
		acceptLossConfirm = true
		chdirTest(t, e.dstDir)
		st2, err := createStorageClosedAtCleanup(t, cfg)
		require.NoError(t, err)
		req, err := acceptLossRequest()
		require.NoError(t, err)
		out, err = captureStdout(t, func() error { return acceptLoss(ctx, cfg, st2, e.ckptKey, keyVersion, req) })
		require.NoError(t, err, "accept-loss naming the anchor's head; output:\n%s", out)
		assert.Regexp(t, fmt.Sprintf(`accepts 3 event\(s\) after audit event #\d+ \(certified through #%d\)`, head), out,
			"exactly the 3 events the anchor certifies beyond the archive (PostgreSQL ids may skip, so the surviving head is not named)")
		assert.Contains(t, out, "(anchor file "+anchor+")")
		assert.Contains(t, out, "Accepted: seal #1")
		closeTestStorage(st2)

		c, _ = e.startDst(t, cfg, keyVersion)
		full = fullAuditVerification(t, c)
		require.Equal(t, core.AuditVerifyStatusSealed, full.Status, "after the accepted loss: %s %s", full.Reason, full.NotProvenReason)
	})
}

// anchorHeadID reads the head id an export-checkpoint file certifies.
func anchorHeadID(t *testing.T, path string) uint {
	t.Helper()
	raw, err := os.ReadFile(path) // #nosec G304 -- a file this test wrote
	require.NoError(t, err)
	var b auditverify.ExternalAnchorBundle
	require.NoError(t, json.Unmarshal(raw, &b))
	return uint(b.HeadID)
}
