package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/storage/auditsync"
)

// GET /system/info carries security.audit_sync (ADR-112 Amendment 8, Decision
// 1) while the SQLite -wal sync task runs, including a failure and the
// fail-closed flag, and omits it everywhere else.
func TestMakeSystemInfoHandler_ReportsAuditSync(t *testing.T) {
	cfg := &config.Config{}
	cfg.Storage.Type = "local"
	read := func() map[string]any {
		rr := httptest.NewRecorder()
		MakeSystemInfoHandler(cfg, freshCoreS12(t))(rr,
			userCtxForTest(httptest.NewRequest(http.MethodGet, "/api/v1/system/info", nil)))
		require.Equal(t, http.StatusOK, rr.Code)
		var resp map[string]any
		require.NoError(t, json.NewDecoder(rr.Body).Decode(&resp))
		return resp["data"].(map[string]any)["security"].(map[string]any)
	}

	_, present := read()["audit_sync"]
	require.False(t, present, "no task runs: audit_sync must be absent")

	unregister := auditsync.Register(func() auditsync.Status {
		return auditsync.Status{IntervalMS: 500, Pending: true, SyncsTotal: 7, FailuresTotal: 3, ConsecutiveFailures: 3, FailedClosedToStrict: true}
	})
	got, present := read()["audit_sync"]
	unregister()
	require.True(t, present)
	require.Equal(t, map[string]any{
		"interval_ms": 500.0, "pending": true, "syncs_total": 7.0, "failures_total": 3.0,
		"consecutive_failures": 3.0, "failed_closed_to_strict": true,
	}, got)

	_, present = read()["audit_sync"]
	require.False(t, present, "after the task stopped audit_sync is absent again")
}
