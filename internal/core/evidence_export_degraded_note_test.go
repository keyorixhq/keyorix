package core

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestExportComplianceEvidence_DegradedNoteNamesAreasOnceWithoutErrorText: a degraded
// export's compliance.evidence_exported row names each failed collection area once
// (degradedAreas), never the storage error behind it, which stays in the pack's
// degraded_reasons and the log (INV-CORE-audit-description-no-external-error-text).
func TestExportComplianceEvidence_DegradedNoteNamesAreasOnceWithoutErrorText(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db, _ := newEvidenceExportCore(t)
	// The SoD rollup reads sod_policies: without it, the posture and the evidence pack
	// both degrade with SQLite's "no such table" text.
	require.NoError(t, db.Migrator().DropTable(&models.SoDPolicy{}))

	res, err := c.ExportComplianceEvidence(ctx, t.TempDir())
	require.NoError(t, err)
	require.True(t, res.Degraded, "the export is degraded")
	require.NotEmpty(t, res.DegradedReasons)
	assert.Contains(t, strings.Join(res.DegradedReasons, "; "), "no such table", "the pack keeps the error text")

	var ev models.AuditEvent
	require.NoError(t, db.Where("event_type = ?", "compliance.evidence_exported").First(&ev).Error)
	_, note, found := strings.Cut(ev.Description, "collection failure(s)): ")
	require.True(t, found, "the row carries the DEGRADED note: %q", ev.Description)
	assert.NotContains(t, ev.Description, "no such table", "the row names areas, not the error")
	areas := strings.Split(note, "; ")
	assert.Contains(t, areas, "sod_violations")
	assert.Contains(t, areas, "evidence:sod_violations")
	seen := map[string]bool{}
	for _, a := range areas {
		assert.False(t, seen[a], "area %q named twice in %q", a, note)
		seen[a] = true
	}
}
