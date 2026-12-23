package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// #5892: a rename without a description must not write back a description it read
// earlier. A concurrent description-only edit lands right after the first read of the
// project row (the handler's, before the fix; core's, after); it must survive the
// rename, and the response must carry it.
func TestCatalogHandler_UpdateProject_OmittedDescriptionKeepsConcurrentEdit(t *testing.T) {
	h, db, projectID := setupProjectMFAToggleTest(t)
	require.NoError(t, db.Model(&models.Project{}).Where("id = ?", projectID).Update("description", "original").Error)

	var once sync.Once
	fired := false
	require.NoError(t, db.Callback().Query().After("gorm:query").Register("desc-race:after-project-read", func(tx *gorm.DB) {
		if tx.Statement.Table != "projects" {
			return
		}
		once.Do(func() {
			fired = true
			edit := db.Session(&gorm.Session{NewDB: true}).Model(&models.Project{}).Where("id = ?", projectID).Update("description", "edited by B")
			require.NoError(t, edit.Error)
		})
	}))

	req := withUserCtx(withChiParam(httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"name":"renamed"}`)), "id", itoa(projectID)))
	w := httptest.NewRecorder()
	h.UpdateProject(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.True(t, fired, "the project row was never read: the interleaving under test never happened")

	var p models.Project
	require.NoError(t, db.First(&p, projectID).Error)
	assert.Equal(t, "renamed", p.Name)
	assert.Equal(t, "edited by B", p.Description, "a rename without a description must not overwrite a concurrent description edit")
	assert.Contains(t, w.Body.String(), "edited by B", "the response shows the stored description")
}
