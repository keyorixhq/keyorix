package auditverify_test

// The untrusted-seal-record exception to B4 (deep review L3 of #6278): once
// publication has been on, a directory with files but none of this
// deployment's anchors reads BROKEN, except while the seal record fails its
// signature. No anchor can authenticate then (every anchor is bound to the
// seal list), so the directory is not evidence on its own and the seal
// problem is reported instead. The control keeps the seal record intact and
// reads the B4 BROKEN, so the exception test cannot pass vacuously.
//
// Not parallel: a full verification takes the cross-replica advisory lock,
// which is database-wide on PostgreSQL (see rollback_anchor_dir_test.go).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
)

const b4Reason = "anchor publication has been on since audit event #"

// sealedMarkerDirJunkOnly publishes under the marker, accepts a loss (one seal
// record), forges the record's MAC when forge is set, then leaves only a
// junk file in the read-only directory and returns the next start's
// incremental status after a full verification.
func sealedMarkerDirJunkOnly(t *testing.T, e *truncEnv, forge bool) *core.AuditVerifyReport {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root writes into a mode-0500 directory; the catch-up would re-publish the anchor")
	}
	e.log(10, 0)
	_, _, err := e.core.WriteAuditCheckpoint(e.ctx)
	require.NoError(t, err)
	dir := t.TempDir()
	c := e.restartedCoreWithAnchors(dir)
	require.EqualValues(t, 1, e.count(markerCountSQL), "test premise: the marker is in the trail")

	maxID := e.count("SELECT MAX(id) FROM audit_events")
	e.exec("DELETE FROM audit_events WHERE id = ?", maxID-3)
	plan, err := c.PlanAuditLossAcceptance(e.ctx, core.AuditLossRequest{BrokenIDs: []uint{uint(maxID - 2)},
		Operator: "ops", OSUser: "keyorix", Reason: "INC-1", Evidence: sealDiffEvidence})
	require.NoError(t, err)
	_, err = c.AcceptAuditLoss(e.ctx, plan)
	require.NoError(t, err)
	if forge {
		val, found, err := e.local.GetSystemMetadata(e.ctx, "audit_seals")
		require.NoError(t, err)
		require.True(t, found, "test premise: one seal record")
		parts := strings.Split(val, "\x1f")
		require.Len(t, parts, 4, "test premise: one aseal-v1 line")
		parts[3] = strings.Repeat("0", 64)
		require.NoError(t, e.local.SetSystemMetadata(e.ctx, "audit_seals", strings.Join(parts, "\x1f")))
	}

	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.NotEmpty(t, files, "test premise: an anchor was published")
	for _, f := range files {
		require.NoError(t, os.Remove(filepath.Join(dir, f.Name())))
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "junk.json"), []byte("{not an anchor"), 0o600))
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	restarted := e.restartedCoreWithAnchors(dir)
	e.fullVerification(restarted)
	r, err := restarted.VerifyAuditChainIncremental(e.ctx)
	require.NoError(t, err)
	return r
}

func TestAnchorRead_MarkerSealedJunkOnly_IntactSealRecord_Broken(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		r := sealedMarkerDirJunkOnly(t, e, false)
		require.Equal(t, core.AuditVerifyStatusBroken, r.Status, "%s %s", r.Reason, r.NotProvenReason)
		assert.Contains(t, r.Reason, "none of the 1 files in the anchor directory")
		assert.Contains(t, r.Reason, b4Reason)
	})
}

func TestAnchorRead_MarkerSealedJunkOnly_UntrustedSealRecord_NotB4(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		r := sealedMarkerDirJunkOnly(t, e, true)
		require.NotEqual(t, core.AuditVerifyStatusValid, r.Status, "an untrusted seal record never reads valid")
		assert.NotContains(t, r.Reason, b4Reason, "the junk-only directory is not the B4 BROKEN while the seal record is untrusted")
		assert.NotContains(t, r.Reason, "none of the 1 files in the anchor directory")
		assert.Contains(t, r.Reason+" "+r.NotProvenReason, "seal", "the seal problem is what is reported")
	})
}
