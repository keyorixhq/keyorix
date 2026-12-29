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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
