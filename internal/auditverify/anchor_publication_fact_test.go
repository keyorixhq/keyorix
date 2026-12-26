package auditverify_test

// D2 of FABLE-INFOSEC-AUDIT-1 (INFOSEC-AUDIT-ANCHOR-1): the fact that anchor
// publication was on lives in signed state, not only in the marker row. A
// retention purge that removes the marker signs its id into the retention
// anchor, so emptying the anchor directory afterwards still reads BROKEN
// (before: the directory read as a fresh install and the whole trail could be
// rolled back unnoticed).

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/core"
)

// purgeMarkerAway publishes anchors to dir (writing the marker), then moves
// the clock 30 days on and purges with 7-day retention, which removes the
// marker. It returns the clock the later cores must run on.
func purgeMarkerAway(t *testing.T, e *truncEnv, dir string) func() time.Time {
	t.Helper()
	e.log(5, 0)
	_, _, err := e.core.WriteAuditCheckpoint(e.ctx)
	require.NoError(t, err)
	c := e.restartedCoreWithAnchors(dir)
	require.EqualValues(t, 1, e.count(markerCountSQL), "test premise: the marker is in the trail")

	later := time.Now().Add(30 * 24 * time.Hour)
	clock := func() time.Time { return later }
	c.SetClockForTesting(clock)
	e.log(3, -25*24*time.Hour) // after the purge cutoff: they survive
	_, _, err = c.WriteAuditCheckpoint(e.ctx)
	require.NoError(t, err)
	res, err := c.PurgeAuditLogs(e.ctx, core.AuditLogRetentionConfig{RetentionDays: 7})
	require.NoError(t, err)
	require.Positive(t, res.DeletedCount)
	require.Zero(t, e.count(markerCountSQL), "test premise: the purge removed the marker")
	return clock
}

func emptyDir(t *testing.T, dir string) {
	t.Helper()
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.NotEmpty(t, files, "test premise: anchors were published")
	for _, f := range files {
		require.NoError(t, os.Remove(filepath.Join(dir, f.Name())))
	}
}

func TestAnchorRead_MarkerPurgedThenDirEmptied_Broken(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := t.TempDir()
		clock := purgeMarkerAway(t, e, dir)
		emptyDir(t, dir)

		c := e.restartedCore()
		c.SetClockForTesting(clock)
		c.SetAuditAnchorPublisher(auditanchor.New(dir))
		require.NoError(t, c.StartAuditAnchorPublication(e.ctx))
		r, err := c.VerifyAuditChainIncremental(e.ctx)
		require.NoError(t, err)
		require.Equal(t, core.AuditVerifyStatusBroken, r.Status, "%s %s", r.Reason, r.NotProvenReason)
		require.Contains(t, r.Reason, "anchor publication has been on since audit event #")
		require.Zero(t, anchorFileCount(t, dir), "the start's catch-up must not fill the emptied directory")
	})
}
