package auditverify_test

// B4 of the FABLE-INFOSEC-AUDIT-1 review: the anchor-publication marker is
// consulted only when the directory holds no file at all. A writer who deletes
// every authentic anchor and leaves one file that does not authenticate (a
// foreign key version, or garbage) gets not_proven naming the unauthenticated
// file, not the BROKEN an emptied directory reads (ADR-127 §5.4 row 2). These
// tests pin that characterisation so a change to it is noticed; they are not a
// statement that it is right.
//
// The status is read after a completed full verification: before the first
// full walk on a fresh start the report is already not_proven ("no full
// verification has completed yet") and that masks the anchor read's verdict,
// so an authentic directory would read the same. The control test keeps the
// authentic anchor and must read valid, so the pin cannot go vacuous.
//
// Not parallel: a full verification takes the cross-replica advisory lock,
// which is database-wide on PostgreSQL (see rollback_anchor_dir_test.go).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
)

// markerDirReplacedBy publishes under the marker; unless plant is nil it
// empties the directory and lets plant put one non-authenticating file there.
// It then makes the directory read-only (the start's catch-up cannot add this
// trail's own anchor), runs a full verification on the next start and returns
// that start's incremental status.
func markerDirReplacedBy(t *testing.T, e *truncEnv, plant func(dir string)) *core.AuditVerifyReport {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root writes into a mode-0500 directory; the catch-up would re-publish the anchor")
	}
	e.log(5, 0)
	_, _, err := e.core.WriteAuditCheckpoint(e.ctx)
	require.NoError(t, err)
	dir := t.TempDir()
	e.restartedCoreWithAnchors(dir)
	require.EqualValues(t, 1, e.count(markerCountSQL), "test premise: the marker is in the trail")
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.NotEmpty(t, files, "test premise: an anchor was published")
	if plant != nil {
		for _, f := range files {
			require.NoError(t, os.Remove(filepath.Join(dir, f.Name())))
		}
		plant(dir)
	}
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	c := e.restartedCoreWithAnchors(dir)
	e.fullVerification(c) // the pending-first-walk not_proven otherwise masks the anchor verdict
	r, err := c.VerifyAuditChainIncremental(e.ctx)
	require.NoError(t, err)
	return r
}

func TestAnchorRead_MarkerAndAuthenticAnchor_Valid(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		r := markerDirReplacedBy(t, e, nil)
		require.Equal(t, core.AuditVerifyStatusValid, r.Status, "%s %s", r.Reason, r.NotProvenReason)
	})
}

func TestAnchorRead_MarkerAndOnlyForeignEpochFile_NotProvenNotBroken(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		r := markerDirReplacedBy(t, e, func(dir string) {
			b := *e.anchorBundle()
			b.KeyVersion = "v0"
			b.Signature = auditverify.SignCheckpoint(&auditverify.Checkpoint{ChainedEvents: b.ChainedEvents, HeadID: b.HeadID, HeadHash: b.HeadHash, KeyVersion: b.KeyVersion},
				[]byte(strings.Repeat("k", 32)))
			_, err := auditverify.PublishAnchorFile(dir, &b)
			require.NoError(t, err)
		})
		require.Equal(t, core.AuditVerifyStatusNotProven, r.Status, "%s %s", r.Reason, r.NotProvenReason)
		require.Contains(t, r.NotProvenReason, "none of the 1 anchor files")
	})
}

func TestAnchorRead_MarkerAndOnlyGarbageFile_NotProvenNotBroken(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		r := markerDirReplacedBy(t, e, func(dir string) {
			require.NoError(t, os.WriteFile(filepath.Join(dir, "anchor-garbage.json"), []byte("{}"), 0o600))
		})
		require.Equal(t, core.AuditVerifyStatusNotProven, r.Status, "%s %s", r.Reason, r.NotProvenReason)
		require.Contains(t, r.NotProvenReason, "none of the 1 anchor files")
	})
}
