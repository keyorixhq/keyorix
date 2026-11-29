package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestExportAuditLogsCSV_RowRecordsTheAppliedFilter: the audit.exported row names the
// filter the export actually applied. A query value parseAuditCSVFilter ignores
// (unparseable) is not on record as a filter, and the raw query text never reaches the row.
func TestExportAuditLogsCSV_RowRecordsTheAppliedFilter(t *testing.T) {
	f := newExportFixture(t)
	h := NewAuditHandler(f.core)

	url := "/api/v1/audit/export.csv?limit=50&project_id=7&user_id=not-a-number&since=2026-01-02T03:04:05%2B02:00&until=garbage"
	w := httptest.NewRecorder()
	h.ExportAuditLogsCSV(w, withUserCtx(httptest.NewRequest(http.MethodGet, url, nil)))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var row models.AuditEvent
	require.NoError(t, f.db.Where("event_type = ?", "audit.exported").First(&row).Error)
	assert.Contains(t, row.Description, "limit=50 project_id=7 since=2026-01-02T01:04:05Z")
	assert.NotContains(t, row.Description, "user_id", "an unparseable user_id was not applied")
	assert.NotContains(t, row.Description, "until", "an unparseable until was not applied")
	assert.NotContains(t, row.Description, "not-a-number")
	assert.NotContains(t, row.Description, "garbage")
}
