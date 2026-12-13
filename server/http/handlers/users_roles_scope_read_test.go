package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

type scopedRoleEntry struct {
	ID            uint   `json:"id"`
	Name          string `json:"name"`
	ProjectID     uint   `json:"project_id"`
	EnvironmentID uint   `json:"environment_id"`
}

func getScopedUserRoles(t *testing.T, h *UsersRolesHandler, userID uint) []scopedRoleEntry {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/users/%d/roles", userID), nil)
	req = withUserCtx(withChiParam(req, "id", fmt.Sprintf("%d", userID)))
	w := httptest.NewRecorder()
	h.GetUserRolesForUser(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var env struct {
		Data struct {
			Roles []scopedRoleEntry `json:"roles"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env), w.Body.String())
	return env.Data.Roles
}

// TestGetUserRolesForUser_OneEntryPerScopeGrant_ROLESSCOPEREAD1: a role held both
// globally and in a project is listed once per grant, each with its own scope, so a
// client can tell the install-wide grant from the project one.
func TestGetUserRolesForUser_OneEntryPerScopeGrant_ROLESSCOPEREAD1(t *testing.T) {
	cs, db := freshCoreS12WithAdmin(t)
	h := NewUsersRolesHandler(cs)

	user := &models.User{Username: "scope-read-user", Email: "scope-read@example.com", PasswordHash: "x"}
	require.NoError(t, db.Create(user).Error)
	roleR := &models.Role{Name: "scope-read-r"}
	roleS := &models.Role{Name: "scope-read-s"}
	require.NoError(t, db.Create(roleR).Error)
	require.NoError(t, db.Create(roleS).Error)
	for _, g := range []models.UserRole{
		{UserID: user.ID, RoleID: roleR.ID},                                 // R, global
		{UserID: user.ID, RoleID: roleR.ID, ProjectID: 7},                   // R, project 7
		{UserID: user.ID, RoleID: roleS.ID, ProjectID: 9, EnvironmentID: 3}, // S, project 9 env 3
	} {
		require.NoError(t, db.Create(&g).Error)
	}

	got := getScopedUserRoles(t, h, user.ID)

	want := []scopedRoleEntry{
		{ID: roleR.ID, Name: "scope-read-r"},
		{ID: roleR.ID, Name: "scope-read-r", ProjectID: 7},
		{ID: roleS.ID, Name: "scope-read-s", ProjectID: 9, EnvironmentID: 3},
	}
	assert.ElementsMatch(t, want, got)
}

// TestGetUserRolesForUser_NoGrantsIsEmptyList_ROLESSCOPEREAD1: a user with no grant gets
// an empty list, never null.
func TestGetUserRolesForUser_NoGrantsIsEmptyList_ROLESSCOPEREAD1(t *testing.T) {
	cs, db := freshCoreS12WithAdmin(t)
	h := NewUsersRolesHandler(cs)
	user := &models.User{Username: "scope-read-none", Email: "scope-read-none@example.com", PasswordHash: "x"}
	require.NoError(t, db.Create(user).Error)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/users/x/roles", nil)
	req = withUserCtx(withChiParam(req, "id", fmt.Sprintf("%d", user.ID)))
	w := httptest.NewRecorder()
	h.GetUserRolesForUser(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"roles":[]`)
}
