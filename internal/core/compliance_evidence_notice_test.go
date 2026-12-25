package core

import (
	"bytes"
	"context"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ADR-134 §6.4: the evidence pack carries the closed segments. When the notice
// cannot be read (the seal row's table is unreadable) that is not "no segments":
// the pack is still produced and its posture is degraded, like every other
// evidence section.
func TestGenerateComplianceEvidence_DegradesWhenTheIntegrityNoticeCannotBeRead(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db := compliancePostureCoreDB(t)
	require.NoError(t, db.AutoMigrate(&models.SystemMetadata{}, &models.AuditEvent{}, &models.AuditCheckpoint{}))
	c.SetAuditCheckpointKey(bytes.Repeat([]byte{0x7}, 32), "v1")

	// Control: with the table readable the same pack does not degrade for this section.
	ev, err := c.GenerateComplianceEvidence(ctx)
	require.NoError(t, err)
	require.NotNil(t, ev.Posture)
	assert.False(t, containsSubstring(ev.Posture.DegradedReasons, "evidence:audit_segments"), "got %v", ev.Posture.DegradedReasons)

	// The notice reads system_metadata (the seal row); make it unreadable.
	require.NoError(t, db.Migrator().DropTable(&models.SystemMetadata{}))
	_, _, rerr := c.storage.GetSystemMetadata(ctx, auditSealsKey)
	require.Error(t, rerr, "the read must fail, or the test does not exercise the degrade")

	ev, err = c.GenerateComplianceEvidence(ctx)
	require.NoError(t, err, "an unreadable notice must not abort the pack")
	require.NotNil(t, ev.Posture)
	assert.True(t, ev.Posture.Degraded, "an unreadable integrity notice must flip the shared Degraded signal")
	assert.True(t, containsSubstring(ev.Posture.DegradedReasons, "evidence:audit_segments"), "got %v", ev.Posture.DegradedReasons)
	assert.Empty(t, ev.Segments)
	assert.Empty(t, ev.IntegrityNotice)
}
