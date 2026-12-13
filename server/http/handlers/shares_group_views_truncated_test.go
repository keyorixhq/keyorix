package handlers

// shares_group_views_truncated_test.go — ADMIN-LIST-TAILS-1: GET /groups/{id}/shares and
// /groups/{id}/shared-secrets mark a list cut off at the storage row cap with
// data.truncated = true (a marker on a 200, not an error), and omit it otherwise.

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

func TestListGroupViewsHandler_TruncatedMarker(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(
		&models.SecretNode{}, &models.ShareRecord{}, &models.AccessRequest{}, &models.SecretACL{}, &models.Group{},
		&models.User{}, &models.Role{}, &models.UserRole{}, &models.Permission{}, &models.RolePermission{},
		&models.UserGroup{}, &models.GroupRole{}, &models.Project{}, &models.Environment{},
	))
	role := &models.Role{Name: "admin", BypassesPermissionChecks: true}
	require.NoError(t, db.Create(role).Error)
	require.NoError(t, db.Create(&models.UserRole{UserID: 1, RoleID: role.ID}).Error)
	for id := uint(1); id <= 3; id++ {
		require.NoError(t, db.Create(&models.SecretNode{ID: id, Name: "s", IsSecret: true, OwnerID: 1}).Error)
	}

	const small, flooded = 7, 8
	shareRows := func(group uint, n int) {
		rows := make([]*models.ShareRecord, n)
		for i := range rows {
			rows[i] = &models.ShareRecord{SecretID: uint(i%3) + 1, OwnerID: 1, RecipientID: group, IsGroup: true, Permission: "read"}
		}
		require.NoError(t, db.CreateInBatches(rows, 500).Error)
	}
	shareRows(small, 3)
	shareRows(flooded, 10005)

	h, err := NewShareHandler(core.NewKeyorixCore(store.NewLocalStorage(db)))
	require.NoError(t, err)

	call := func(handler http.HandlerFunc, group string) map[string]any {
		req := withUserCtx(withChiParam(httptest.NewRequest(http.MethodGet, "/api/v1/groups/"+group, nil), "id", group))
		w := httptest.NewRecorder()
		handler(w, req)
		require.Equal(t, http.StatusOK, w.Code, "a truncated list is a 200 with a marker, not an error")
		return decodeData(t, w)
	}

	for name, handler := range map[string]http.HandlerFunc{"shares": h.ListGroupShares, "shared-secrets": h.ListGroupSharedSecrets} {
		t.Run(name, func(t *testing.T) {
			require.NotContains(t, call(handler, "7"), "truncated", "a complete list carries no marker")
			require.Equal(t, true, call(handler, "8")["truncated"], "a list cut off at the storage cap says so")
		})
	}
	t.Run("the shares list is the capped rows", func(t *testing.T) {
		require.Len(t, call(h.ListGroupShares, "8")["shares"], 10000)
	})
}
