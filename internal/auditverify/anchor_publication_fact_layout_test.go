package auditverify_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
)

// Control: the same purge with the directory left alone reads as before, and
// the anchor carries the marker's id under the checkpoint key.
func TestAnchorRead_MarkerPurgedDirIntact_NotBroken(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := t.TempDir()
		clock := purgeMarkerAway(t, e, dir)

		raw, found, err := e.open().GetSystemMetadata(e.ctx, retentionAnchorMetaKey)
		require.NoError(t, err)
		require.True(t, found)
		a, ok := auditverify.ParseRetentionAnchorValue(raw)
		require.True(t, ok, "%q", raw)
		require.Equal(t, "v4p", a.Layout)
		require.NotZero(t, a.PublicationSince)
		require.True(t, a.SigMatches(fixedCheckpointKey))

		c := e.restartedCoreWithAnchors(dir)
		c.SetClockForTesting(clock)
		r, err := c.VerifyAuditChainIncremental(e.ctx)
		require.NoError(t, err)
		require.NotEqual(t, core.AuditVerifyStatusBroken, r.Status, "%s", r.Reason)
	})
}
