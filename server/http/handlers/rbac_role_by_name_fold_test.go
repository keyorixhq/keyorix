package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/identity"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// #5909: GET /api/v1/roles/by-name folds case (role names are unique ignoring
// case) and answers with the STORED spelling. The grant paths stay exact; that
// side is pinned in internal/core (TestRoleNameRule_ReadFoldsGrantPathsAreExact).
func TestRBACHandler_GetRoleByName_FoldsAndShowsStoredSpelling_5909(t *testing.T) {
	handler, _, db := setupRBACTestWithDB(t)
	st := store.NewLocalStorage(db)
	for _, name := range []string{"Named Role 5909", "Ärzte Team"} {
		fn, err := identity.NewFoldedName(name)
		require.NoError(t, err)
		_, err = st.CreateRole(t.Context(), fn, "")
		require.NoError(t, err)
	}

	get := func(typed string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/roles/by-name?name="+url.QueryEscape(typed), nil)
		w := httptest.NewRecorder()
		handler.GetRoleByName(w, withUserCtx(req))
		return w
	}
	storedName := func(w *httptest.ResponseRecorder) string {
		var env struct {
			Data struct {
				Name string `json:"name"`
			} `json:"data"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env), w.Body.String())
		return env.Data.Name
	}

	for typed, want := range map[string]string{
		"Named Role 5909": "Named Role 5909", // exact
		"named role 5909": "Named Role 5909",
		"NAMED ROLE 5909": "Named Role 5909",
		"ärzte team":      "Ärzte Team",
		"ÄRZTE TEAM":      "Ärzte Team",
	} {
		w := get(typed)
		require.Equal(t, http.StatusOK, w.Code, typed)
		assert.Equal(t, want, storedName(w), typed)
	}
	assert.Equal(t, http.StatusNotFound, get("named role 5910").Code)
	assert.Equal(t, http.StatusNotFound, get("named  role 5909").Code, "a spelling the fold does not equate is another name")
}
