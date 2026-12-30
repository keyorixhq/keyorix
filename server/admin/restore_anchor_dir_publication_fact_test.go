package admin

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// D2 of FABLE-INFOSEC-AUDIT-1 (INFOSEC-AUDIT-ANCHOR-1): the source ran with
// publication on and a retention purge then removed the marker row. The
// archive's signed retention anchor carries the marker's id, so an empty
// configured directory is still refused (before: restored as a fresh
// install).
func TestAdminRestore_ConfiguredAnchorDirEmpty_MarkerPurged_Refused(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		ctx := context.Background()
		e.events(t, 3)
		e.checkpoint(t)
		e.c.SetAuditAnchorPublisher(auditanchor.New(t.TempDir()))
		require.NoError(t, e.c.StartAuditAnchorPublication(ctx))

		later := time.Now().Add(30 * 24 * time.Hour)
		e.c.SetClockForTesting(func() time.Time { return later })
		ok := true
		for range 3 { // after the purge cutoff: they survive
			require.NoError(t, e.st.LogAuditEvent(ctx, &models.AuditEvent{EventType: "secret.read",
				Description: "after the cutoff", Success: &ok, EventTime: later.Add(-time.Hour).UTC()}))
		}
		e.checkpoint(t)
		res, err := e.c.PurgeAuditLogs(ctx, core.AuditLogRetentionConfig{RetentionDays: 7})
		require.NoError(t, err)
		require.Positive(t, res.DeletedCount)

		archive := e.backup(t)
		empty := t.TempDir()
		configureAnchorDir(t, e.dstCfgPath, empty)
		out, err := e.restore(t, archive)
		require.Error(t, err, "output:\n%s", out)
		assert.Contains(t, err.Error(), empty+" ("+config.AuditAnchorPublicationSettingName+") holds no anchor")
		assert.Contains(t, err.Error(), "this archive's signed retention anchor (marker event #",
			"the marker row is gone; the signed anchor is what refuses")
		e.requireNothingRestored(t)
	})
}
