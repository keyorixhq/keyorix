package handlers

// assign_role_sod_refusal_test.go — CORE-AUTHZ-LOWS-1 item 1. A grant that a separation-of-duties
// policy refuses (core.sodBlockedErr) was an untyped fmt.Errorf, so POST /user-roles classified
// it Internal: HTTP 500 "Failed to assign role" plus an error log line, instead of a 403 refusal
// carrying the policy reason. The refusal now matches core.ErrPermissionDenied.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestAssignRole_SoDRefusalIs403WithPolicyReason(t *testing.T) {
	cs, db := freshCoreS12WithAdmin(t)
	h := NewRBACHandler(cs)

	readPerm := &models.Permission{Name: "sodrefusal.read", Resource: "sodrefusal", Action: "read"}
	writePerm := &models.Permission{Name: "sodrefusal.write", Resource: "sodrefusal", Action: "write"}
	require.NoError(t, db.Create(readPerm).Error)
	require.NoError(t, db.Create(writePerm).Error)
	readRole := &models.Role{Name: "sodrefusal-reader", NameFolded: "sodrefusal-reader", Description: "d", AssignableScope: models.RoleAssignableAny}
	writeRole := &models.Role{Name: "sodrefusal-writer", NameFolded: "sodrefusal-writer", Description: "d", AssignableScope: models.RoleAssignableAny}
	require.NoError(t, db.Create(readRole).Error)
	require.NoError(t, db.Create(writeRole).Error)
	require.NoError(t, db.Create(&models.RolePermission{RoleID: readRole.ID, PermissionID: readPerm.ID}).Error)
	require.NoError(t, db.Create(&models.RolePermission{RoleID: writeRole.ID, PermissionID: writePerm.ID}).Error)

	target := &models.User{Username: "sodrefusal-target", UsernameFolded: "sodrefusal-target", Email: "sodrefusal-target@example.test", EmailFolded: "sodrefusal-target@example.test", AccountState: "active"}
	require.NoError(t, db.Create(target).Error)
	require.NoError(t, db.Create(&models.UserRole{UserID: target.ID, RoleID: readRole.ID}).Error)

	_, err := cs.CreateSoDPolicy(t.Context(), secretsAdminID, "sodrefusal-read-vs-write", "", readPerm.Name, writePerm.Name)
	require.NoError(t, err)

	assign := func(expires bool) *httptest.ResponseRecorder {
		payload := map[string]any{"user_id": target.ID, "role_id": writeRole.ID}
		if expires {
			payload["expires_at"] = "2099-01-01T00:00:00Z"
		}
		body, err := json.Marshal(payload)
		require.NoError(t, err)
		req := withUserCtxID(httptest.NewRequest(http.MethodPost, "/api/v1/user-roles", bytes.NewReader(body)), secretsAdminID, "actor")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.AssignRole(w, req)
		return w
	}
	grants := func() int64 {
		var n int64
		require.NoError(t, db.Model(&models.UserRole{}).Where("user_id = ? AND role_id = ?", target.ID, writeRole.ID).Count(&n).Error)
		return n
	}

	for _, expires := range []bool{false, true} {
		name := map[bool]string{false: "permanent", true: "time-bound"}[expires]
		t.Run(name, func(t *testing.T) {
			w := assign(expires)
			assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
			assert.Contains(t, w.Body.String(), "separation-of-duties", "the refusal carries the policy reason")
			assert.Contains(t, w.Body.String(), "sodrefusal-read-vs-write")
			assert.NotContains(t, w.Body.String(), "Failed to assign role", "a policy refusal is not an internal fault")
			assert.Zero(t, grants(), "the refused grant must not be written")
		})
	}
}

// REVIEW-6303-DEEP-1 MEDIUM-1: the two sibling SoD refusals. POST /groups/{id}/roles and
// POST /users (role / project_assignments) answered 500 for a policy refusal because core built
// them as plain errors.

// sodRefusalRoles seeds secrets-style read/write permissions, one role each, and an SoD policy
// pairing them. Returns the reader and writer roles.
func sodRefusalRoles(t *testing.T, cs *core.KeyorixCore, db *gorm.DB, prefix string) (readRole, writeRole *models.Role) {
	t.Helper()
	readPerm := &models.Permission{Name: prefix + ".read", Resource: prefix, Action: "read"}
	writePerm := &models.Permission{Name: prefix + ".write", Resource: prefix, Action: "write"}
	require.NoError(t, db.Create(readPerm).Error)
	require.NoError(t, db.Create(writePerm).Error)
	readRole = &models.Role{Name: prefix + "-reader", NameFolded: prefix + "-reader", Description: "d", AssignableScope: models.RoleAssignableAny}
	writeRole = &models.Role{Name: prefix + "-writer", NameFolded: prefix + "-writer", Description: "d", AssignableScope: models.RoleAssignableAny}
	require.NoError(t, db.Create(readRole).Error)
	require.NoError(t, db.Create(writeRole).Error)
	require.NoError(t, db.Create(&models.RolePermission{RoleID: readRole.ID, PermissionID: readPerm.ID}).Error)
	require.NoError(t, db.Create(&models.RolePermission{RoleID: writeRole.ID, PermissionID: writePerm.ID}).Error)
	_, err := cs.CreateSoDPolicy(t.Context(), secretsAdminID, prefix+"-read-vs-write", "", readPerm.Name, writePerm.Name)
	require.NoError(t, err)
	return readRole, writeRole
}

func TestAssignRoleToGroup_SoDRefusalIs403WithPolicyReason(t *testing.T) {
	cs, db := freshCoreS12WithAdmin(t)
	h := NewRBACHandler(cs)
	readRole, writeRole := sodRefusalRoles(t, cs, db, "sodgrp")

	member := &models.User{Username: "sodgrp-member", UsernameFolded: "sodgrp-member", Email: "sodgrp-member@example.test", EmailFolded: "sodgrp-member@example.test", AccountState: "active", IsActive: true}
	require.NoError(t, db.Create(member).Error)
	require.NoError(t, db.Create(&models.UserRole{UserID: member.ID, RoleID: readRole.ID}).Error)
	group := &models.Group{Name: "sodgrp-group"}
	require.NoError(t, db.Create(group).Error)
	require.NoError(t, db.Create(&models.UserGroup{UserID: member.ID, GroupID: group.ID}).Error)

	for _, expires := range []bool{false, true} {
		name := map[bool]string{false: "permanent", true: "time-bound"}[expires]
		t.Run(name, func(t *testing.T) {
			payload := map[string]any{"role_id": writeRole.ID}
			if expires {
				payload["expires_at"] = "2099-01-01T00:00:00Z"
			}
			body, err := json.Marshal(payload)
			require.NoError(t, err)
			req := withUserCtxID(httptest.NewRequest(http.MethodPost, "/api/v1/groups/x/roles", bytes.NewReader(body)), secretsAdminID, "actor")
			req = withChiParam(req, "id", strconv.Itoa(int(group.ID)))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.AssignRoleToGroup(w, req)
			assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
			assert.Contains(t, w.Body.String(), "separation-of-duties", "the refusal carries the policy reason")
			assert.Contains(t, w.Body.String(), "sodgrp-read-vs-write")
			assert.NotContains(t, w.Body.String(), "Failed to assign role to group", "a policy refusal is not an internal fault")
			var n int64
			require.NoError(t, db.Model(&models.GroupRole{}).Where("group_id = ? AND role_id = ?", group.ID, writeRole.ID).Count(&n).Error)
			assert.Zero(t, n, "the refused grant must not be written")
		})
	}
}

func TestCreateUserWithAssignments_SoDRefusalIs403WithPolicyReason(t *testing.T) {
	uh, cs, db := freshUserHandlerS12(t)
	readRole, writeRole := sodRefusalRoles(t, cs, db, "sodnew")
	proj := &models.Project{Name: "sodnew-project"}
	require.NoError(t, db.Create(proj).Error)

	body, err := json.Marshal(map[string]any{
		"username": "sodnew-user", "email": "sodnew-user@example.test", "display_name": "SoD New",
		"password": "Sup3rS3cret!Pass", "role": readRole.Name,
		"project_assignments": []map[string]any{{"project_id": proj.ID, "role": writeRole.Name}},
	})
	require.NoError(t, err)
	req := withUserCtxID(httptest.NewRequest(http.MethodPost, "/api/v1/users", bytes.NewReader(body)), secretsAdminID, "actor")
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	uh.CreateUser(w, req)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "separation-of-duties", "the refusal carries the policy reason")
	assert.Contains(t, w.Body.String(), "sodnew-read-vs-write")
	assert.NotContains(t, w.Body.String(), "Failed to create user", "a policy refusal is not an internal fault")
	var n int64
	require.NoError(t, db.Model(&models.User{}).Where("username = ?", "sodnew-user").Count(&n).Error)
	assert.Zero(t, n, "the refused create must not write a user row")
}
