package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// COMMUNITY-FIXES-3 item 6: PUT /api/v1/projects/{id} merges the description. Toggling
// require_mfa (or renaming) without a description used to replace it with "".
func TestCatalogHandler_UpdateProject_OmittedDescriptionIsKept(t *testing.T) {
	h, db, projectID := setupProjectMFAToggleTest(t)
	require.NoError(t, db.Model(&models.Project{}).Where("id = ?", projectID).Update("description", "payments team vault").Error)

	put := func(body string) {
		t.Helper()
		req := withUserCtx(withChiParam(httptest.NewRequest(http.MethodPut, "/", strings.NewReader(body)), "id", itoa(projectID)))
		w := httptest.NewRecorder()
		h.UpdateProject(w, req)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	}
	description := func() string {
		t.Helper()
		var p models.Project
		require.NoError(t, db.First(&p, projectID).Error)
		return p.Description
	}

	put(`{"name":"default","require_mfa":true}`)
	assert.Equal(t, "payments team vault", description(), "toggling require_mfa must not wipe the description")

	put(`{"name":"renamed"}`)
	assert.Equal(t, "payments team vault", description(), "a rename without a description keeps it")

	put(`{"name":"renamed","description":"new text"}`)
	assert.Equal(t, "new text", description(), "a given description replaces it")

	put(`{"name":"renamed","description":""}`)
	assert.Equal(t, "", description(), "an explicit empty description still clears it")
}
