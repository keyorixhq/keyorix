package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// #5286: soft-deleted secrets appear only in the project recycle bin
// (GET /api/v1/projects/{id}/secrets/deleted, its own route gate), never on the main
// list. include_deleted=true on GET /api/v1/secrets is refused with 400 rather than
// ignored, so a caller cannot believe it got the deleted rows; the list itself never
// carries a deleted row, scoped or not.
func TestListSecrets_IncludeDeletedIsRefusedAndNeverListsDeleted(t *testing.T) {
	h, db := freshScopedListFixture(t)
	reader := &models.User{Username: "global-reader-5286", Email: "gr5286@example.com"}
	require.NoError(t, db.Create(reader).Error)
	require.NoError(t, db.Create(&models.UserRole{UserID: reader.ID, RoleID: seedReadRole(t, db, "reader-5286")}).Error)
	proj := &models.Project{Name: "p5286"}
	require.NoError(t, db.Create(proj).Error)
	env := &models.Environment{Name: "e5286", ProjectID: proj.ID}
	require.NoError(t, db.Create(env).Error)
	live := &models.SecretNode{Name: "live-5286", ProjectID: proj.ID, EnvironmentID: env.ID, IsSecret: true, OwnerID: reader.ID, Type: "generic"}
	gone := &models.SecretNode{Name: "deleted-5286", ProjectID: proj.ID, EnvironmentID: env.ID, IsSecret: true, OwnerID: reader.ID, Type: "generic"}
	require.NoError(t, db.Create(live).Error)
	require.NoError(t, db.Create(gone).Error)
	require.NoError(t, db.Delete(gone).Error) // soft delete (ADR-033): the row stays for the recycle bin

	list := func(query string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ListSecrets(w, withUserCtxID2(httptest.NewRequest(http.MethodGet, "/api/v1/secrets"+query, nil), reader.ID, reader.Username))
		return w
	}
	for _, q := range []string{"?include_deleted=true", "?include_deleted=1", "?project_id=" + itoa(proj.ID) + "&include_deleted=true"} {
		w := list(q)
		assert.Equal(t, http.StatusBadRequest, w.Code, "%s: %s", q, w.Body.String())
		assert.NotContains(t, w.Body.String(), "deleted-5286", q)
		assert.Contains(t, w.Body.String(), "/secrets/deleted", "%s: the refusal names the recycle bin", q)
	}
	for _, q := range []string{"", "?include_deleted=false", "?project_id=" + itoa(proj.ID)} {
		w := list(q)
		require.Equal(t, http.StatusOK, w.Code, "%s: %s", q, w.Body.String())
		names := map[string]bool{}
		for _, s := range decodeListResponse(t, w.Body.Bytes()).Secrets {
			names[s.Name] = true
		}
		assert.True(t, names["live-5286"], "%s: the live secret is listed", q)
		assert.False(t, names["deleted-5286"], "%s: a deleted secret is never on the main list", q)
	}
}
