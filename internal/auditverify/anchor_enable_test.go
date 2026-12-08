package auditverify_test

// ADR-127 A1.4 (#5249): turning audit.anchor_publication.dir on for a trail
// that already exists. The first start publishes the newest checkpoint's
// anchor and writes the marker event; a second start writes neither again.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
)

const markerCountSQL = "SELECT COUNT(*) FROM audit_events WHERE event_type = 'system.audit_anchor_publication_enabled'"

func anchorFileCount(t *testing.T, dir string) int {
	t.Helper()
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	return len(files)
}

func TestAnchorEnable_PreExistingTrail_CatchUpAndMarkerOnce(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.log(5, 0)
		_, wrote, err := e.core.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		require.True(t, wrote, "test premise: a trail with a checkpoint written before publication was on")
		dir := t.TempDir()

		e.restartedCoreWithAnchors(dir)
		require.Equal(t, 1, anchorFileCount(t, dir), "the first start publishes the catch-up anchor")
		require.EqualValues(t, 1, e.count(markerCountSQL), "the first start writes the marker")

		c := e.restartedCoreWithAnchors(dir)
		require.Equal(t, 1, anchorFileCount(t, dir), "a second start publishes nothing new")
		require.EqualValues(t, 1, e.count(markerCountSQL), "a second start writes no second marker")

		r, err := c.VerifyAuditChainIncremental(e.ctx)
		require.NoError(t, err)
		require.NotEqual(t, core.AuditVerifyStatusBroken, r.Status, "%s", r.Reason)
		require.NotContains(t, r.NotProvenReason, "anchor", "the enabled directory leaves nothing unproven (the only not_proven is the pending first full walk)")
	})
}

// With no checkpoint yet there is nothing to publish, and a marker in front of
// an empty directory would read BROKEN on the next start: the marker waits for
// the first anchor. Both checkpoint writers bring it: the API's and the
// scheduler's (incremental), which is how a real server writes its first one.
func TestAnchorEnable_NoCheckpointYet_MarkerWaitsForFirstAnchor(t *testing.T) {
	t.Parallel()
	writers := []struct {
		name  string
		write func(c *core.KeyorixCore, e *truncEnv) (bool, error)
	}{
		{"api", func(c *core.KeyorixCore, e *truncEnv) (bool, error) {
			_, wrote, err := c.WriteAuditCheckpoint(e.ctx)
			return wrote, err
		}},
		{"scheduler", func(c *core.KeyorixCore, e *truncEnv) (bool, error) {
			_, wrote, err := c.WriteAuditCheckpointIncremental(e.ctx)
			return wrote, err
		}},
	}
	for _, w := range writers {
		t.Run(w.name, func(t *testing.T) {
			onEachBackend(t, func(t *testing.T, e *truncEnv) {
				e.log(5, 0)
				dir := t.TempDir()

				c := e.restartedCoreWithAnchors(dir)
				require.Zero(t, anchorFileCount(t, dir))
				require.Zero(t, e.count(markerCountSQL), "no marker before an anchor exists")
				r, err := e.restartedCoreWithAnchors(dir).VerifyAuditChainIncremental(e.ctx)
				require.NoError(t, err)
				require.NotEqual(t, core.AuditVerifyStatusBroken, r.Status, "an empty directory without the marker is a fresh install: %s", r.Reason)

				wrote, err := w.write(c, e)
				require.NoError(t, err)
				require.True(t, wrote)
				require.Equal(t, 1, anchorFileCount(t, dir))
				require.EqualValues(t, 1, e.count(markerCountSQL), "the first published anchor brings the marker")
			})
		})
	}
}

// ADR-127 §5.4 row 2: the trail holds the marker and the directory holds no
// anchor (all files removed, or the wrong volume mounted). BROKEN, naming the
// marker event; and nothing is published into the directory afterwards, which
// would hide the evidence on the next start.
func TestAnchorRead_MarkerWithoutAnchors_Broken(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.log(5, 0)
		_, _, err := e.core.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		dir := t.TempDir()
		e.restartedCoreWithAnchors(dir)
		require.EqualValues(t, 1, e.count(markerCountSQL), "test premise: the marker is in the trail")
		files, err := os.ReadDir(dir)
		require.NoError(t, err)
		for _, f := range files {
			require.NoError(t, os.Remove(filepath.Join(dir, f.Name())))
		}

		c := e.restartedCoreWithAnchors(dir)
		r, err := c.VerifyAuditChainIncremental(e.ctx)
		require.NoError(t, err)
		require.Equal(t, core.AuditVerifyStatusBroken, r.Status, "%s %s", r.Reason, r.NotProvenReason)
		require.Contains(t, r.Reason, "anchor publication has been on since audit event #")
		require.Zero(t, anchorFileCount(t, dir), "the start's catch-up must not fill the emptied directory")

		e.log(3, 0)
		_, _, err = c.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		require.Zero(t, anchorFileCount(t, dir), "a checkpoint must not fill the emptied directory either")
		r, err = e.restartedCoreWithAnchors(dir).VerifyAuditChainIncremental(e.ctx)
		require.NoError(t, err)
		require.Equal(t, core.AuditVerifyStatusBroken, r.Status, "the next start still reads BROKEN: %s", r.Reason)
	})
}
