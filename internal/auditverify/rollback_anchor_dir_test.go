package auditverify_test

// ADR-127 §5.3 (#5249): the scenario of
// TestRollbackProof_WholeSnapshotRestored_UndetectedOnBox_AnchorCatches with
// audit.anchor_publication.dir set. The whole trail is restored to an older,
// self-consistent copy while no server runs; the restarted server reads the
// newest published anchor at start and must not report VALID.

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
)

// restartedCoreWithAnchors is restartedCore with the anchor directory wired
// the way the server wires it: after the watermark seed
// (wireSecretEncryption), then StartAuditAnchorPublication
// (wireAuditAnchorPublication).
func (e *truncEnv) restartedCoreWithAnchors(dir string) *core.KeyorixCore {
	e.t.Helper()
	c := e.restartedCore()
	c.SetAuditAnchorPublisher(auditanchor.New(dir))
	require.NoError(e.t, c.StartAuditAnchorPublication(e.ctx))
	return c
}

func TestRollbackProof_WholeSnapshotRestored_DetectedWithAnchorDir(t *testing.T) {
	// Not parallel: a full verification takes the cross-replica advisory
	// lock, which is database-wide on PostgreSQL and shared with the other
	// tests' fixtures there ("another replica is running a full audit
	// verification").
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := t.TempDir()
		e.core.SetAuditAnchorPublisher(auditanchor.New(dir))
		_, after := e.rollbackChain()
		requirePublished(t, dir, after)
		e.restoreSnapshot("s")

		restarted := e.restartedCoreWithAnchors(dir)
		inc, err := restarted.VerifyAuditChainIncremental(e.ctx)
		require.NoError(t, err)
		require.Equal(t, core.AuditVerifyStatusBroken, inc.Status, "`audit verify` on a restarted server read the rolled-back trail as %s: %s %s", inc.Status, inc.Reason, inc.NotProvenReason)
		require.Contains(t, inc.Reason, classHighWaterTruncation)

		full := e.fullVerification(restarted)
		require.Equal(t, core.AuditVerifyStatusBroken, full.Status, "`audit verify --full` on a restarted server: %s %s", full.Reason, full.NotProvenReason)
		require.Contains(t, full.Reason, classHighWaterTruncation)

		_, wrote, err := restarted.WriteAuditCheckpointIncremental(e.ctx)
		require.Error(t, err, "a restarted server must not certify the rolled-back trail")
		require.False(t, wrote)
		st := e.serverStatus()
		require.Equal(t, core.AuditVerifyStatusBroken, st.Status, "the next start without the in-memory state reads BROKEN too: %s", st.Reason)
	})
}

// The rolled-back trail is written past the anchor's count again before a
// server with the directory starts: the count passes, the anchor's head row
// exists with another hash, and the full verification reads BROKEN.
func TestRollbackProof_WholeSnapshotRestoredThenReplayed_DetectedWithAnchorDir(t *testing.T) {
	// Not parallel: a full verification takes the cross-replica advisory
	// lock, which is database-wide on PostgreSQL and shared with the other
	// tests' fixtures there ("another replica is running a full audit
	// verification").
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := t.TempDir()
		e.core.SetAuditAnchorPublisher(auditanchor.New(dir))
		_, after := e.rollbackChain()
		e.restoreSnapshot("s")
		e.log(15, 0)
		require.Greater(t, e.count("SELECT COUNT(*) FROM audit_events"), after.ChainedEvents, "test bug: the count must be back above the anchor's")

		restarted := e.restartedCoreWithAnchors(dir)
		full := e.fullVerification(restarted)
		require.Equal(t, core.AuditVerifyStatusBroken, full.Status, "%s %s", full.Reason, full.NotProvenReason)
		require.Contains(t, full.Reason, "certified head was rewritten")
	})
}

// The replayed trail is certified again before any full verification runs:
// the restarted server writes a checkpoint over the forked rows and publishes
// its anchor, which is now the newest in the directory. The older anchor still
// names the head the fork rewrote, so the full verification reads BROKEN.
func TestRollbackProof_ReplayedThenCheckpointed_OlderAnchorStillChecked(t *testing.T) {
	// Not parallel: full verification (see above).
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := t.TempDir()
		e.core.SetAuditAnchorPublisher(auditanchor.New(dir))
		_, after := e.rollbackChain()
		e.restoreSnapshot("s")
		e.log(15, 0)

		restarted := e.restartedCoreWithAnchors(dir)
		_, wrote, err := restarted.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		require.True(t, wrote, "test premise: the fork is above the anchor's count, so the checkpoint is not refused")
		files, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Greater(t, len(files), 2, "test premise: the forked checkpoint was published next to the older anchors")

		full := e.fullVerification(e.restartedCoreWithAnchors(dir))
		require.Equal(t, core.AuditVerifyStatusBroken, full.Status, "%s %s", full.Reason, full.NotProvenReason)
		require.Contains(t, full.Reason, fmt.Sprintf("audit event #%d", after.HeadID))
		require.Contains(t, full.Reason, "certified head was rewritten")
	})
}

// Anchor files are present but none authenticates under the current key and
// seal list (an earlier key epoch, or altered): the server cannot rule out a
// rollback and reports not_proven, never VALID (ADR-127 §5.4). The directory
// is read-only, or the start's catch-up would publish this trail's own anchor
// next to the foreign one.
func TestAnchorRead_NoneAuthenticates_NotProven(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.rollbackChain()
		b := *e.anchorBundle()
		b.KeyVersion = "v0"
		b.Signature = auditverify.SignCheckpoint(&auditverify.Checkpoint{ChainedEvents: b.ChainedEvents, HeadID: b.HeadID, HeadHash: b.HeadHash, KeyVersion: b.KeyVersion},
			[]byte(strings.Repeat("k", 32)))
		dir := t.TempDir()
		_, err := auditverify.PublishAnchorFile(dir, &b)
		require.NoError(t, err)
		require.NoError(t, os.Chmod(dir, 0o500))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

		r, err := e.restartedCoreWithAnchors(dir).VerifyAuditChainIncremental(e.ctx)
		require.NoError(t, err)
		require.Equal(t, core.AuditVerifyStatusNotProven, r.Status, "%s %s", r.Reason, r.NotProvenReason)
		require.Contains(t, r.NotProvenReason, "none of the 1 anchor files")
	})
}

// The directory becomes unreadable while the server runs: the next full
// verification reports not_proven naming it (an anchor directory that cannot
// be read is not treated as empty).
func TestAnchorRead_UnreadableAtRuntime_NotProven(t *testing.T) {
	// Not parallel: runs a full verification (see above).
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode-000 directory; the unreadable case cannot be built")
	}
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := t.TempDir()
		e.core.SetAuditAnchorPublisher(auditanchor.New(dir))
		e.rollbackChain()
		restarted := e.restartedCoreWithAnchors(dir)
		require.NoError(t, os.Chmod(dir, 0))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

		full := e.fullVerification(restarted)
		require.Equal(t, core.AuditVerifyStatusNotProven, full.Status, "%s %s", full.Reason, full.NotProvenReason)
		require.Contains(t, full.NotProvenReason, "cannot be read")
	})
}
