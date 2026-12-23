package handlers

// status_code_corrections_test.go — client refusals that used to answer 500.
//
//   - POST /projects/{id}/members and PUT /projects/{id}/members/{userId} name a user
//     that does not exist: 404, with a fixed text.
//   - POST /admin/jobs/purge-audit-logs while a deployment-wide legal hold is active:
//     409. The refusal itself is unchanged: nothing is deleted, and the same request
//     succeeds once the hold is lifted.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const scMissingUserID = "999999"

func TestProjectMemberWrites_UnknownUserIs404(t *testing.T) {
	cs := freshCoreS11(t)
	bootstrapS11(t, cs, "sc404")
	h := NewCatalogHandler(cs)

	t.Run("POST members", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"user_id":`+scMissingUserID+`,"role":"project_viewer"}`))
		req = withUserCtxS14(withChiParamsS8(req, map[string]string{"id": "1"}))
		w := httptest.NewRecorder()
		h.AddProjectMember(w, req)
		require.Equal(t, http.StatusNotFound, w.Code, "body: %s", w.Body.String())
		assert.Contains(t, w.Body.String(), `"User not found"`)
	})
	t.Run("PUT members/{userId}", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"role":"project_viewer"}`))
		req = withUserCtxS14(withChiParamsS8(req, map[string]string{"id": "1", "userId": scMissingUserID}))
		w := httptest.NewRecorder()
		h.UpdateProjectMember(w, req)
		require.Equal(t, http.StatusNotFound, w.Code, "body: %s", w.Body.String())
		assert.Contains(t, w.Body.String(), `"User not found"`)
	})
}

func TestPurgeAuditLogs_LegalHoldIs409AndLiftResumes(t *testing.T) {
	cs := freshCoreS11(t)
	bootstrapS11(t, cs, "schold")
	h := NewAdminJobsHandler(cs)
	ctx := context.Background()

	_, err := cs.PlaceLegalHold(ctx, 1, "status code corrections")
	require.NoError(t, err)

	w := postPurgeAuditLogs(h.PurgeAuditLogsJob, map[string]any{"retention_days": 30}, true)
	require.Equal(t, http.StatusConflict, w.Code, "body: %s", w.Body.String())
	assert.Contains(t, w.Body.String(), "legal hold is active")

	require.NoError(t, cs.LiftLegalHold(ctx, 1, "done"))
	w = postPurgeAuditLogs(h.PurgeAuditLogsJob, map[string]any{"retention_days": 30}, true)
	require.Equal(t, http.StatusOK, w.Code, "the same request must succeed once the hold is lifted; body: %s", w.Body.String())
}
