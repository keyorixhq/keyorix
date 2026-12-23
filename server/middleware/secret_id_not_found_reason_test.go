package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// INV-KSYNC-gone-only-on-server-reason (server half, #5595): the scoped by-id gate
// (GET /api/v1/secrets/{id}, the k8s-sync agent's value read) answers a secret that does
// not exist with a 404 whose details.reason is "secret_not_found", the same body for a
// never-existed and a soft-deleted secret. The 404 still reaches only a caller who holds
// the permission globally; any other caller (no role, or a project-scoped holder) gets
// for a missing secret exactly the 403 an existing secret it may not read answers, with
// no reason: the reason adds no existence signal. Not covered: the read-fault branch
// (503 or 403, never the reason; scope_resolver_read_fault_test.go) and the handler's
// own 404 (server/http/handlers/secret_not_found_reason_test.go).
func TestScopedSecretIDNotFoundCarriesReason(t *testing.T) {
	const wantReason = "secret_not_found" // the wire value the agent matches, not the Go constant
	db := newScopedTestDB(t)
	seedAdmin(t, db, 1)
	require.NoError(t, db.Create(&models.User{ID: 2, Username: "noroles", AccountState: "active"}).Error)
	require.NoError(t, db.Create(&models.User{ID: 3, Username: "projreader", AccountState: "active"}).Error)
	require.NoError(t, db.Create(&models.Project{ID: 1, Name: "proj"}).Error)
	require.NoError(t, db.Create(&models.Project{ID: 2, Name: "other"}).Error)
	require.NoError(t, db.Create(&models.Environment{ID: 1, ProjectID: 1, Name: "prod"}).Error)
	require.NoError(t, db.Create(&models.Environment{ID: 2, ProjectID: 2, Name: "prod"}).Error)
	require.NoError(t, db.Create(&models.SecretNode{ID: 1, ProjectID: 1, EnvironmentID: 1, Name: "readable"}).Error)
	require.NoError(t, db.Create(&models.SecretNode{ID: 2, ProjectID: 1, EnvironmentID: 1, Name: "deleted"}).Error)
	require.NoError(t, db.Delete(&models.SecretNode{ID: 2}).Error) // soft delete
	require.NoError(t, db.Create(&models.SecretNode{ID: 3, ProjectID: 2, EnvironmentID: 2, Name: "elsewhere"}).Error)
	// User 3 holds secrets.read on project 1 only.
	perm := models.Permission{Name: "secrets.read", Resource: "secrets", Action: "read"}
	require.NoError(t, db.Create(&perm).Error)
	role := models.Role{Name: "proj-reader", NameFolded: "proj-reader"}
	require.NoError(t, db.Create(&role).Error)
	require.NoError(t, db.Create(&models.RolePermission{RoleID: role.ID, PermissionID: perm.ID}).Error)
	require.NoError(t, db.Create(&models.UserRole{UserID: 3, RoleID: role.ID, ProjectID: 1}).Error)
	cs := core.NewKeyorixCore(store.NewLocalStorage(db))

	byID := func(userID, id uint) *httptest.ResponseRecorder {
		sid := strconv.FormatUint(uint64(id), 10)
		req := makeRequest(t, http.MethodGet, "/secrets/"+sid, map[string]string{"id": sid}, &UserContext{UserID: userID, ActorType: core.ActorTypeUser}, cs)
		rec := httptest.NewRecorder()
		handleScopedSecretPermissionRequest(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}), rec, req, "secrets.read", "id", "")
		return rec
	}

	// A global holder: never-existed and soft-deleted answer one identical 404 with the reason.
	var first string
	for _, id := range []uint{999, 2} {
		rec := byID(1, id)
		require.Equal(t, http.StatusNotFound, rec.Code, id)
		var b map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &b), id)
		assert.Equal(t, "NotFound", b["error"], id)
		assert.Equal(t, "Resource not found", b["message"], id)
		assert.EqualValues(t, 404, b["code"], id)
		assert.Equal(t, map[string]any{"reason": wantReason}, b["details"], id)
		if first == "" {
			first = rec.Body.String()
		}
		assert.Equal(t, first, rec.Body.String(), "secret %d: every missing-secret 404 has the same body", id)
	}

	// Not a global holder: a missing secret answers the same 403 as an existing secret the
	// caller may not read, with no reason.
	for _, tc := range []struct {
		name   string
		userID uint
		denied uint // an existing secret this caller may not read
	}{
		{"no role", 2, 1},
		{"project-scoped holder", 3, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			denied := byID(tc.userID, tc.denied)
			require.Equal(t, http.StatusForbidden, denied.Code)
			for _, id := range []uint{999, 2} {
				rec := byID(tc.userID, id)
				assert.Equal(t, http.StatusForbidden, rec.Code, id)
				assert.Equal(t, denied.Body.String(), rec.Body.String(), id)
				assert.NotContains(t, rec.Body.String(), wantReason, id)
			}
		})
	}

	// Control: the project-scoped holder reads its own project's secret.
	assert.Equal(t, http.StatusOK, byID(3, 1).Code)
}
