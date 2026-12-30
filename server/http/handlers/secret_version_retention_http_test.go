package handlers

// INFOSEC-VERSION-RETENTION-1: keep_versions on PUT /api/v1/projects/{id} and
// POST /api/v1/secrets/{id}/versions/purge-old at the handler.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/server/http/handlers/contracttest"
)

func TestCatalogHandler_UpdateProject_KeepVersions(t *testing.T) {
	h, db, projectID := setupProjectMFAToggleTest(t)
	put := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		req := withUserCtx(withChiParam(httptest.NewRequest(http.MethodPut, "/", strings.NewReader(body)), "id", itoa(projectID)))
		w := httptest.NewRecorder()
		h.UpdateProject(w, req)
		return w
	}
	stored := func() *int {
		t.Helper()
		var p models.Project
		require.NoError(t, db.First(&p, projectID).Error)
		return p.KeepVersions
	}

	w := put(`{"name":"default","keep_versions":2}`)
	require.Equal(t, http.StatusOK, w.Code, "exactly the lower bound is accepted: %s", w.Body.String())
	require.NotNil(t, stored())
	assert.Equal(t, 2, *stored())

	w = put(`{"name":"default","keep_versions":3}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NotNil(t, stored())
	assert.Equal(t, 3, *stored())
	assert.Contains(t, w.Body.String(), `"keep_versions":3`)

	w = put(`{"name":"default"}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NotNil(t, stored(), "an omitted keep_versions leaves the limit as it is")
	assert.Equal(t, 3, *stored())

	for _, bad := range []string{`0`, `1`, `-4`, `"5"`, `2.5`} {
		w = put(`{"name":"default","keep_versions":` + bad + `}`)
		assert.Equal(t, http.StatusBadRequest, w.Code, "keep_versions %s: %s", bad, w.Body.String())
		assert.Contains(t, w.Body.String(), "at least 2", bad)
		assert.Equal(t, 3, *stored(), "a refused value changes nothing")
	}

	w = put(`{"name":"default","keep_versions":null}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Nil(t, stored(), "null clears the project's limit")

	var n int64
	require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", core.EventProjectKeepVersionsChanged).Count(&n).Error)
	assert.Equal(t, int64(3), n, "set to 2, set to 3, cleared")
}

func TestCatalogHandler_UpdateProject_KeepVersionsNeedsRolesAssign(t *testing.T) {
	h, db, projectID := setupProjectMFAToggleTest(t)
	require.NoError(t, db.Where("user_id = ?", 1).Delete(&models.UserRole{}).Error)
	req := withUserCtx(withChiParam(httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"name":"default","keep_versions":3}`)), "id", itoa(projectID)))
	w := httptest.NewRecorder()
	h.UpdateProject(w, req)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	var p models.Project
	require.NoError(t, db.First(&p, projectID).Error)
	assert.Nil(t, p.KeepVersions)
}

func TestPurgeOldSecretVersions_Handler(t *testing.T) {
	h, _, db := newVersionsHandlerS13(t)
	require.NoError(t, db.AutoMigrate(&models.SecretVersionComment{}))
	projID, envID := seedProjectEnvS13(t, db, "purge-old")
	seed := func(name string, versions int) *models.SecretNode {
		t.Helper()
		s := &models.SecretNode{Name: name, ProjectID: projID, EnvironmentID: envID, OwnerID: 1, Type: "static"}
		require.NoError(t, db.Create(s).Error)
		for i := 1; i <= versions; i++ {
			require.NoError(t, db.Create(&models.SecretVersion{SecretNodeID: s.ID, VersionNumber: i, EncryptedValue: []byte("x"), CreatedAt: time.Now()}).Error)
		}
		return s
	}
	count := func(id uint) int64 {
		t.Helper()
		var n int64
		require.NoError(t, db.Model(&models.SecretVersion{}).Where("secret_node_id = ?", id).Count(&n).Error)
		return n
	}
	post := func(id, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := withUserCtx(withChiParam(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)), "id", id))
		w := httptest.NewRecorder()
		h.PurgeOldSecretVersions(w, req)
		return w
	}
	s := seed("purge-old-target", 4)
	other := seed("purge-old-other", 3)

	for _, body := range []string{`{}`, `{"confirm":false}`, `not json`} {
		w := post(itoa(s.ID), body)
		assert.Equal(t, http.StatusBadRequest, w.Code, body)
		assert.Equal(t, int64(4), count(s.ID), "%s: nothing removed without confirm", body)
	}

	w := post(itoa(s.ID), `{"confirm":true}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp struct {
		Data purgeOldVersionsWire `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, purgeOldVersionsWire{Removed: 3, CurrentVersion: 4}, resp.Data)
	assert.Equal(t, int64(1), count(s.ID))
	assert.Equal(t, int64(3), count(other.ID), "another secret keeps its versions")

	assert.Equal(t, http.StatusNotFound, post("999999", `{"confirm":true}`).Code)
	assert.Equal(t, http.StatusBadRequest, post("abc", `{"confirm":true}`).Code)

	// A deployment-wide legal hold refuses the purge: 409, nothing removed.
	require.NoError(t, db.AutoMigrate(&models.LegalHold{}))
	require.NoError(t, db.Create(&models.LegalHold{Reason: "litigation", PlacedBy: 1, PlacedAt: time.Now()}).Error)
	held := seed("purge-old-held", 3)
	w = post(itoa(held.ID), `{"confirm":true}`)
	assert.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "legal hold is active")
	assert.Equal(t, int64(3), count(held.ID), "a purge under a legal hold removes nothing")
}

func TestContract_PurgeOldSecretVersions(t *testing.T) {
	h, cs, _, projID, envID := freshSecretFixturePR4(t)
	secret := pr4CreateSecret(t, cs, projID, envID, "contract-purge-old-target")
	_, err := cs.UpdateSecretWithPermissionCheck(context.Background(), &core.UpdateSecretRequest{
		ID: secret.ID, Value: []byte("v2"), UpdatedBy: "pr4-admin", UserID: 1,
	})
	require.NoError(t, err)

	req := withUserCtx(withChiParamsPR2(
		httptest.NewRequest(http.MethodPost, "/api/v1/secrets/1/versions/purge-old", strings.NewReader(`{"confirm":true}`)),
		"id", pr4SecretIDStr(secret.ID),
	))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.PurgeOldSecretVersions(w, req)

	contracttest.AssertOpenAPIResponse(t, req, w)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}
