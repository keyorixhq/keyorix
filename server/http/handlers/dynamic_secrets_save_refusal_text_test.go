package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// DSN-SAVE-TAILS-2 / REVIEW-5476-DEEP-1 MEDIUM-1: core refuses a plaintext redis or
// mongodb admin_dsn and a hostless postgres or mysql one at save, but over HTTP both
// reached the admin as the generic "an internal error occurred" text, with no hint
// what to fix. The refusal must reach the client as 400 with its own text, and that
// text must carry neither the credentials nor the host.

var saveRefusalCases = []struct{ name, backend, dsn, want string }{
	{"redis plaintext", "redis", "redis://u:p@8.8.8.8:6379/0", "without TLS"},
	{"mongodb plaintext", "mongodb", "mongodb://u:p@8.8.8.8:27017/admin", "without TLS"},
	{"mysql hostless", "mysql", "u:p@tcp()/db?tls=true", "names no host"},
	{"postgres hostless", "postgres", "postgres://u:p@/db?sslmode=verify-full", "names no host"},
}

// goodDSN is an accepted admin_dsn per backend, for the config the update test edits.
var goodDSN = map[string]string{
	"redis":    "rediss://u:p@8.8.8.8:6380/0",
	"mongodb":  "mongodb://u:p@8.8.8.8:27017/admin?tls=true",
	"mysql":    "u:p@tcp(8.8.8.8:3306)/db?tls=true",
	"postgres": "postgres://u:p@8.8.8.8:5432/db?sslmode=verify-full",
}

func assertSaveRefusalBody(t *testing.T, w *httptest.ResponseRecorder, want string) {
	t.Helper()
	assert.Equal(t, http.StatusBadRequest, w.Code)
	body := w.Body.String()
	assert.Contains(t, body, want, "the client is told what to fix")
	assert.NotContains(t, body, "an internal error occurred")
	assert.NotContains(t, body, "u:p")
	assert.NotContains(t, body, "8.8.8.8", "the refusal names no host")
}

func postCreateConfig(t *testing.T, h *DynamicSecretHandler, projectID uint, name, backend, adminDSN string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"name": name, "project_id": projectID, "backend_type": backend, "admin_dsn": adminDSN,
	})
	require.NoError(t, err)
	req := withUserCtx(httptest.NewRequest(http.MethodPost, "/api/v1/dynamic-secrets/configs", bytes.NewReader(body)))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.CreateConfig(w, req)
	return w
}

func TestDynamic_CreateConfig_SaveRefusalReachesClient(t *testing.T) {
	cs, _ := freshCoreS12WithAdmin(t)
	h := NewDynamicSecretHandler(cs)
	proj, err := cs.Storage().CreateProject(context.Background(), &models.Project{Name: "save-refusal-create"})
	require.NoError(t, err)
	for _, tc := range saveRefusalCases {
		t.Run(tc.name, func(t *testing.T) {
			assertSaveRefusalBody(t, postCreateConfig(t, h, proj.ID, "refused", tc.backend, tc.dsn), tc.want)
		})
	}
}

func TestDynamic_UpdateAdminDSN_SaveRefusalReachesClient(t *testing.T) {
	cs, _ := freshCoreS12WithAdmin(t)
	h := NewDynamicSecretHandler(cs)
	proj, err := cs.Storage().CreateProject(context.Background(), &models.Project{Name: "save-refusal-update"})
	require.NoError(t, err)
	for _, tc := range saveRefusalCases {
		t.Run(tc.name, func(t *testing.T) {
			created := postCreateConfig(t, h, proj.ID, "edit-"+tc.backend+"-"+tc.want, tc.backend, goodDSN[tc.backend])
			require.Equal(t, http.StatusOK, created.Code, created.Body.String())
			var resp struct {
				Data struct {
					ID uint `json:"id"`
				} `json:"data"`
			}
			require.NoError(t, json.Unmarshal(created.Body.Bytes(), &resp))
			require.NotZero(t, resp.Data.ID)

			body, err := json.Marshal(map[string]any{"admin_dsn": tc.dsn})
			require.NoError(t, err)
			req := withUserCtx(withChiParam(
				httptest.NewRequest(http.MethodPut, "/", bytes.NewReader(body)),
				"id", uintToStrS13(resp.Data.ID),
			))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.UpdateConfigAdminDSN(w, req)
			assertSaveRefusalBody(t, w, tc.want)
		})
	}
}
