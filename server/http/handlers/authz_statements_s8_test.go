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
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/server/middleware"
)

// S8 (ADR-037): the per-project MFA gate applies to interactive sessions only.
// A request that carries no interactive session (a personal access token, a
// machine token) is exempt, and the same principal arriving as a session
// without a second factor is blocked on the same project.
func TestS8_ProjectMFAGateAppliesToSessionsOnly(t *testing.T) {
	require.NoError(t, i18n.Initialize(&config.Config{Locale: config.LocaleConfig{Language: "en", FallbackLanguage: "en"}}))

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.User{}, &models.Role{}, &models.UserRole{},
		&models.Permission{}, &models.RolePermission{}, &models.Group{}, &models.GroupRole{},
		&models.UserGroup{}, &models.Project{}, &models.Environment{}, &models.AuditEvent{}))

	require.NoError(t, db.Create(&models.User{ID: 1, Username: "alice", AccountState: "active"}).Error)
	adminRole := &models.Role{Name: "admin", BypassesPermissionChecks: true}
	require.NoError(t, db.Create(adminRole).Error)
	require.NoError(t, db.Create(&models.UserRole{UserID: 1, RoleID: adminRole.ID}).Error)
	require.NoError(t, db.Create(&models.Project{ID: 1, Name: "needs-mfa", RequireMFA: true}).Error)
	require.NoError(t, db.Create(&models.Environment{ID: 10, ProjectID: 1, Name: "prod"}).Error)

	handler, err := NewSecretHandler(core.NewKeyorixCore(store.NewLocalStorage(db)))
	require.NoError(t, err)

	post := func(u *middleware.UserContext) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{
			"name": "API_KEY", "value": "v", "project_id": 1, "environment_id": 10, "type": "static",
		})
		r := httptest.NewRequest(http.MethodPost, "/api/v1/secrets", bytes.NewReader(body))
		r = r.WithContext(context.WithValue(r.Context(), middleware.GetUserContextKey(), u))
		rr := httptest.NewRecorder()
		handler.CreateSecret(rr, r)
		return rr
	}

	machineID := uint(1)
	for _, tc := range []struct {
		name    string
		u       *middleware.UserContext
		blocked bool
	}{
		{"session without second factor", &middleware.UserContext{UserID: 1, ActorType: core.ActorTypeUser, SessionAuth: true}, true},
		{"session with second factor", &middleware.UserContext{UserID: 1, ActorType: core.ActorTypeUser, SessionAuth: true, SessionSecondFactor: true}, false},
		{"personal access token", &middleware.UserContext{UserID: 1, ActorType: core.ActorTypeUser, SessionAuth: false}, false},
		{"machine token", &middleware.UserContext{ActorType: core.ActorTypeMachine, MachineIdentityID: &machineID}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := post(tc.u)
			if tc.blocked {
				assert.Equal(t, http.StatusForbidden, rr.Code)
				assert.Contains(t, rr.Body.String(), "ProjectMFARequired")
				return
			}
			assert.NotContains(t, rr.Body.String(), "ProjectMFARequired",
				"S8: a non-session principal must not be stopped by the project MFA gate")
		})
	}
}
