package http

// AUDIT-503-MAP-1: a security-relevant mutation whose audit row cannot be recorded
// (core.ErrMutationAuditUnavailable: the transaction rolled back, nothing changed)
// answers a retryable 503 with a Retry-After header and the stable code
// audit_unavailable, over the real router. Before, each handler fell through to its
// generic 500 (InternalError). The audit store is made to refuse rows by a trigger,
// so the real storage path fails exactly as an unavailable audit store would.
//
// AUDIT-503-TAILS-NOV-1 adds the routes #4718 and #4721 made fail closed: secret
// dependencies (add, remove), auto-rotate, the retention override, environment clone
// and copy-secrets (mutations: nothing changed), and the audit CSV export, the
// compliance evidence pack and the secret access-log export (exports: nothing was
// sent, the export's own message).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const (
	auditOutageMutationMessage = "could not record the change in the audit log; nothing was changed, retry"
	auditOutageExportMessage   = "could not record the export in the audit log; nothing was exported, retry"
)

func TestAuditOutage_MutationsAnswerRetryable503_OverTheRouter(t *testing.T) {
	w := buildRefusalFamilyWorld(t)
	ctx := context.Background()

	// Fixtures, created while the audit log still works: three secrets in the source
	// environment (one dependency edge between the first two), and an empty
	// destination environment.
	newSecret := func(name string) *models.SecretNode {
		t.Helper()
		s, err := w.c.CreateSecret(ctx, &core.CreateSecretRequest{
			Name: name, Value: []byte("outage-" + name), ProjectID: w.projID, EnvironmentID: w.envID,
			Type: "password", CreatedBy: "guardadmin", OwnerID: w.adminID,
		})
		require.NoError(t, err)
		return s
	}
	secA, secB, secC := newSecret("outage-a"), newSecret("outage-b"), newSecret("outage-c")
	edge, err := w.c.AddSecretDependency(ctx, core.ActorTypeUser, w.adminID, secA.ID, secB.ID, "", 0)
	require.NoError(t, err)
	dest, err := w.c.CreateEnvironment(ctx, w.projID, "outage-dest")
	require.NoError(t, err)

	countWhere := func(model any, query string, args ...any) func(t *testing.T) int64 {
		return func(t *testing.T) int64 {
			t.Helper()
			var n int64
			require.NoError(t, w.db.Model(model).Where(query, args...).Count(&n).Error)
			return n
		}
	}
	secretPath := fmt.Sprintf("/api/v1/secrets/%d", secA.ID)
	envPath := fmt.Sprintf("/api/v1/projects/%d/environments/%d", w.projID, w.envID)

	cases := []struct {
		name    string
		method  string // default POST
		path    string
		body    map[string]any
		message string // default: the mutation text
		// count reads the state the request must leave unchanged (nil for an export).
		count func(t *testing.T) int64
		// check runs on the refusal, for what the generic envelope check cannot see.
		check func(t *testing.T, rec *httptest.ResponseRecorder)
	}{
		{name: "create group", path: "/api/v1/groups", body: map[string]any{"name": "outage-group"},
			count: func(t *testing.T) int64 { return countRows(t, w, &models.Group{}) }},
		{name: "create role", path: "/api/v1/roles", body: map[string]any{"name": "outage-role", "description": "d", "permissions": []string{"secrets.read"}},
			count: func(t *testing.T) int64 { return countRows(t, w, &models.Role{}) }},
		{name: "create project", path: "/api/v1/projects", body: map[string]any{"name": "outage-project"},
			count: func(t *testing.T) int64 { return countRows(t, w, &models.Project{}) }},

		// Mutations of #4718: refused with their audit row, nothing changed.
		{name: "add secret dependency", path: secretPath + "/dependencies", body: map[string]any{"depends_on_id": secC.ID},
			count: countWhere(&models.SecretDependency{}, "1 = 1")},
		{name: "remove secret dependency", method: http.MethodDelete, path: fmt.Sprintf("%s/dependencies/%d", secretPath, edge.ID),
			count: countWhere(&models.SecretDependency{}, "1 = 1")},
		{name: "enable auto-rotate", method: http.MethodPatch, path: secretPath + "/auto-rotate", body: map[string]any{"enabled": true},
			count: countWhere(&models.SecretNode{}, "auto_rotate = ?", true)},
		{name: "set retention override", method: http.MethodPatch, path: secretPath + "/retention", body: map[string]any{"retention_override_days": 30},
			count: countWhere(&models.SecretNode{}, "retention_override_days > 0")},
		{name: "clone environment", path: envPath + "/clone", body: map[string]any{"destination_environment_id": dest.ID},
			count: countWhere(&models.SecretNode{}, "environment_id = ?", dest.ID)},
		{name: "copy environment secrets", path: envPath + "/copy-secrets", body: map[string]any{"target_environment_id": dest.ID},
			count: countWhere(&models.SecretNode{}, "environment_id = ?", dest.ID)},

		// Exports of #4721: delivered only after their audit row committed, so the
		// refusal carries the export's own text and none of the exported data.
		{name: "export audit log as CSV", method: http.MethodGet, path: "/api/v1/audit/export.csv", message: auditOutageExportMessage,
			check: requireNoCSV},
		{name: "compliance evidence pack", method: http.MethodGet, path: "/api/v1/compliance/evidence", message: auditOutageExportMessage,
			check: func(t *testing.T, rec *httptest.ResponseRecorder) {
				t.Helper()
				assert.NotContains(t, rec.Body.String(), "audit_anchor", "no part of the evidence pack was sent")
			}},
		{name: "export secret access log", method: http.MethodGet, path: secretPath + "/access-log/export?format=csv", message: auditOutageExportMessage,
			check: requireNoCSV},
	}

	require.NoError(t, w.db.Exec(
		`CREATE TRIGGER refuse_all_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`).Error)
	t.Cleanup(func() { require.NoError(t, w.db.Exec(`DROP TRIGGER IF EXISTS refuse_all_audit`).Error) })

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var before int64
			if tc.count != nil {
				before = tc.count(t)
			}
			method := tc.method
			if method == "" {
				method = http.MethodPost
			}
			var reqBody *bytes.Reader
			if tc.body != nil {
				b, err := json.Marshal(tc.body)
				require.NoError(t, err)
				reqBody = bytes.NewReader(b)
			} else {
				reqBody = bytes.NewReader(nil)
			}
			req := httptest.NewRequest(method, tc.path, reqBody)
			req.Header.Set("Authorization", "Bearer "+w.tokens["session"])
			if tc.body != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			rec := httptest.NewRecorder()
			w.router.ServeHTTP(rec, req)

			require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
			assert.Equal(t, "5", rec.Header().Get("Retry-After"))
			var env struct {
				Success bool   `json:"success"`
				Error   string `json:"error"`
				Message string `json:"message"`
				Code    int    `json:"code"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env), rec.Body.String())
			assert.False(t, env.Success)
			assert.Equal(t, "audit_unavailable", env.Error)
			assert.Equal(t, http.StatusServiceUnavailable, env.Code)
			wantMessage := tc.message
			if wantMessage == "" {
				wantMessage = auditOutageMutationMessage
			}
			assert.Equal(t, wantMessage, env.Message, "the sentinel's fixed text, never the wrapped cause")
			if tc.count != nil {
				assert.Equal(t, before, tc.count(t), "nothing was changed")
			}
			if tc.check != nil {
				tc.check(t, rec)
			}
		})
	}
}

// requireNoCSV asserts a refused CSV export sent no CSV: the answer is the JSON error
// envelope, not an attachment, and carries no CSV header row.
func requireNoCSV(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	assert.NotContains(t, rec.Header().Get("Content-Type"), "text/csv")
	assert.Empty(t, rec.Header().Get("Content-Disposition"), "a refused export is not an attachment")
	assert.False(t, strings.HasPrefix(rec.Body.String(), "id,") || strings.Contains(rec.Body.String(), "event_time"),
		"no part of the export was sent")
}

func countRows(t *testing.T, w *guardParityWorld, model any) int64 {
	t.Helper()
	var n int64
	require.NoError(t, w.db.Model(model).Count(&n).Error)
	return n
}
