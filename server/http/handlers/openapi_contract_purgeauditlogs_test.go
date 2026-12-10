package handlers

// OPENAPI-TRUTH-1: POST /api/v1/admin/jobs/purge-audit-logs is documented in
// openapi.yaml; the 200 and 400 bodies are validated against that schema here.

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/server/http/handlers/contracttest"
)

func newPurgeAuditLogsContractReq(body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/jobs/purge-audit-logs", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	return withUserCtx(req)
}

func TestContractPurgeAuditLogs_Success(t *testing.T) {
	h := newAuditRetentionHandler(t)
	req := newPurgeAuditLogsContractReq(`{"retention_days": 30}`)
	w := httptest.NewRecorder()
	h.PurgeAuditLogsJob(w, req)

	contracttest.AssertOpenAPIResponse(t, req, w)
	require.Equal(t, http.StatusOK, w.Code)
}

func TestContractPurgeAuditLogs_BadRequest(t *testing.T) {
	h := newAuditRetentionHandler(t)
	// retention_days below the 7-day floor is the handler's documented 400.
	req := newPurgeAuditLogsContractReq(`{"retention_days": 1}`)
	w := httptest.NewRecorder()
	h.PurgeAuditLogsJob(w, req)

	contracttest.AssertOpenAPIResponse(t, req, w)
	require.Equal(t, http.StatusBadRequest, w.Code)
}
