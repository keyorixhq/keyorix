// audit_system_jobs_handler_test.go — GET /audit/logs hides the scheduler's own
// admin_job.* heartbeat rows (actor system) by default, and from the total, and
// lists them again on include_system_jobs=true (#4807). Export reads every row
// regardless. Real in-memory SQLite.
package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func eventTypes(logs []AuditLogEntry) []string {
	out := make([]string, 0, len(logs))
	for _, e := range logs {
		out = append(out, e.EventType)
	}
	return out
}

func TestAuditLogs_SystemJobHeartbeatsHiddenByDefault(t *testing.T) {
	cs, db := freshAuditSearchCore(t)
	now := time.Now().UTC().Add(-time.Hour)
	jobReq := "job-req-1"
	require.NoError(t, db.Create(&models.AuditEvent{EventType: "admin_job.anomaly_alerts_run", ActorType: "system", RequestID: &jobReq, EventTime: now}).Error)
	require.NoError(t, db.Create(&models.AuditEvent{EventType: "secret.read", EventTime: now.Add(time.Second)}).Error)
	h := NewAuditHandler(cs)
	const path = "/api/v1/audit/logs"

	code, def, body := callAudit(t, h.GetAuditLogs, path, url.Values{})
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, []string{"secret.read"}, eventTypes(def.Data.Logs))
	require.EqualValues(t, 1, *def.Data.Total, "the header total must match the filtered list")

	code, exact, body := callAudit(t, h.GetAuditLogs, path, url.Values{"include_total": {"true"}})
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, []string{"secret.read"}, eventTypes(exact.Data.Logs))
	require.EqualValues(t, 1, *exact.Data.Total)

	code, opt, body := callAudit(t, h.GetAuditLogs, path, url.Values{"include_system_jobs": {"true"}})
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, []string{"secret.read", "admin_job.anomaly_alerts_run"}, eventTypes(opt.Data.Logs))
	require.EqualValues(t, 2, *opt.Data.Total)

	// Any value other than "true" keeps the default.
	code, off, body := callAudit(t, h.GetAuditLogs, path, url.Values{"include_system_jobs": {"false"}})
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, []string{"secret.read"}, eventTypes(off.Data.Logs))

	// Asking for a heartbeat exactly, by its action or its request_id, lists it
	// without the opt-in; an unrelated action filter keeps the default.
	code, byAction, body := callAudit(t, h.GetAuditLogs, path, url.Values{"action": {"admin_job.anomaly_alerts_run"}})
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, []string{"admin_job.anomaly_alerts_run"}, eventTypes(byAction.Data.Logs))
	code, byRequest, body := callAudit(t, h.GetAuditLogs, path, url.Values{"request_id": {"job-req-1"}})
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, []string{"admin_job.anomaly_alerts_run"}, eventTypes(byRequest.Data.Logs))
	code, other, body := callAudit(t, h.GetAuditLogs, path, url.Values{"action": {"secret.read"}})
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, []string{"secret.read"}, eventTypes(other.Data.Logs))

	// Export is untouched: it still sees every row.
	code, _, csvBody := callAudit(t, h.ExportAuditLogsCSV, "/api/v1/audit/export.csv", url.Values{})
	require.Equal(t, http.StatusOK, code, csvBody)
	require.Contains(t, csvBody, "admin_job.anomaly_alerts_run")
	require.Contains(t, csvBody, "secret.read")
}

// TestAuditVerify_CountsHeartbeatRows: the chain walk covers every row, whatever the
// list shows (#4807). The list answers one row; verify must account for both.
func TestAuditVerify_CountsHeartbeatRows(t *testing.T) {
	cs, db := freshAuditSearchCore(t)
	now := time.Now().UTC().Add(-time.Hour)
	require.NoError(t, db.Create(&models.AuditEvent{EventType: "admin_job.anomaly_alerts_run", ActorType: "system", EventTime: now}).Error)
	require.NoError(t, db.Create(&models.AuditEvent{EventType: "secret.read", EventTime: now.Add(time.Second)}).Error)
	h := NewAuditHandler(cs)

	code, def, body := callAudit(t, h.GetAuditLogs, "/api/v1/audit/logs", url.Values{})
	require.Equal(t, http.StatusOK, code, body)
	require.Len(t, def.Data.Logs, 1, "the list hides the heartbeat")

	req := withUserCtx(httptest.NewRequest(http.MethodGet, "/api/v1/audit/verify", nil))
	w := httptest.NewRecorder()
	h.VerifyAuditChain(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var env struct {
		Data struct {
			Chained   int `json:"chained_events"`
			Unchained int `json:"unchained_events"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env), w.Body.String())
	require.Equal(t, 2, env.Data.Chained+env.Data.Unchained, "verify counts the heartbeat row too: %s", w.Body.String())
}
