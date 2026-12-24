package auditverify_test

// B4 of the FABLE-INFOSEC-AUDIT-1 review: the anchor-publication marker is
// consulted only when the directory holds no file at all. A writer who deletes
// every authentic anchor and leaves one file that does not authenticate (a
// foreign key version, or garbage) gets not_proven, not the BROKEN an emptied
// directory reads (ADR-127 §5.4 row 2). These tests pin that characterisation
// so a change to it is noticed; they are not a statement that it is right.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
)

// markerDirReplacedBy publishes under the marker, empties the directory,
// lets plant put one non-authenticating file there, makes the directory
// read-only (the start's catch-up cannot add this trail's own anchor) and
// returns the next start's incremental status.
func markerDirReplacedBy(t *testing.T, e *truncEnv, plant func(dir string)) *core.AuditVerifyReport {
	t.Helper()
	e.log(5, 0)
	_, _, err := e.core.WriteAuditCheckpoint(e.ctx)
	require.NoError(t, err)
	dir := t.TempDir()
	e.restartedCoreWithAnchors(dir)
	require.EqualValues(t, 1, e.count(markerCountSQL), "test premise: the marker is in the trail")
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.NotEmpty(t, files, "test premise: an anchor was published")
	for _, f := range files {
		require.NoError(t, os.Remove(filepath.Join(dir, f.Name())))
	}
	plant(dir)
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	r, err := e.restartedCoreWithAnchors(dir).VerifyAuditChainIncremental(e.ctx)
	require.NoError(t, err)
	return r
}

func TestAnchorRead_MarkerAndOnlyForeignEpochFile_NotProvenNotBroken(t *testing.T) {
	t.Parallel()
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
		require.NotEqual(t, core.AuditVerifyStatusValid, r.Status)
	})
}

func TestAnchorRead_MarkerAndOnlyGarbageFile_NotProvenNotBroken(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		r := markerDirReplacedBy(t, e, func(dir string) {
			require.NoError(t, os.WriteFile(filepath.Join(dir, "anchor-garbage.json"), []byte("{}"), 0o600))
		})
		require.Equal(t, core.AuditVerifyStatusNotProven, r.Status, "%s %s", r.Reason, r.NotProvenReason)
	})
}
