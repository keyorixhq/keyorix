package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// INV-KOP-gone-only-on-server-reason (server half): on GET /api/v1/secrets/value?ref= the
// 404 for a secret that does not exist carries details.reason = "secret_not_found", the
// marker the operator requires before it reads a 404 as "the secret is gone" (additive:
// error, message and code keep their values). The existence oracle is unchanged: a
// never-existed, a soft-deleted secret and a missing project answer the same body, and a
// caller who does not hold the permission globally still gets the 403 a denial gets.
// The scoped by-id gate's 404 carries no reason. Not verified here: the router's generic
// 404 (TestRouterNotFoundCarriesNoReason in server/http).
func TestScopedSecretRefNotFoundCarriesReason(t *testing.T) {
	const wantReason = "secret_not_found" // the wire value the operator matches, not the Go constant
	db := newScopedTestDB(t)
	seedAdmin(t, db, 1)
	require.NoError(t, db.Create(&models.User{ID: 2, Username: "noroles", AccountState: "active"}).Error)
	require.NoError(t, db.Create(&models.Project{ID: 1, Name: "proj"}).Error)
	require.NoError(t, db.Create(&models.Environment{ID: 1, ProjectID: 1, Name: "prod"}).Error)
	require.NoError(t, db.Create(&models.SecretNode{ID: 1, ProjectID: 1, EnvironmentID: 1, Name: "live"}).Error)
	require.NoError(t, db.Create(&models.SecretNode{ID: 2, ProjectID: 1, EnvironmentID: 1, Name: "deleted"}).Error)
	require.NoError(t, db.Delete(&models.SecretNode{ID: 2}).Error) // soft delete
	cs := core.NewKeyorixCore(store.NewLocalStorage(db))

	byRef := func(userID uint, ref string) *httptest.ResponseRecorder {
		req := makeRequest(t, http.MethodGet, "/secrets/value?ref="+ref, nil, &UserContext{UserID: userID, ActorType: core.ActorTypeUser}, cs)
		rec := httptest.NewRecorder()
		handleScopedSecretRefPermissionRequest(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}), rec, req, "secrets.read")
		return rec
	}

	var first string
	for _, ref := range []string{"proj/prod/never-existed", "proj/prod/deleted", "no-such-project/prod/x"} {
		rec := byRef(1, ref)
		require.Equal(t, http.StatusNotFound, rec.Code, ref)
		var b map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &b), ref)
		assert.Equal(t, "NotFound", b["error"], ref)
		assert.Equal(t, "Resource not found", b["message"], ref)
		assert.EqualValues(t, 404, b["code"], ref)
		assert.Equal(t, map[string]any{"reason": wantReason}, b["details"], ref)
		if first == "" {
			first = rec.Body.String()
		}
		assert.Equal(t, first, rec.Body.String(), "%s: every missing-secret 404 has the same body", ref)
	}

	// A caller without a global grant: a missing secret answers exactly the 403 an existing
	// secret it may not read answers, with no reason.
	denied := byRef(2, "proj/prod/live")
	require.Equal(t, http.StatusForbidden, denied.Code)
	for _, ref := range []string{"proj/prod/never-existed", "proj/prod/deleted"} {
		rec := byRef(2, ref)
		assert.Equal(t, http.StatusForbidden, rec.Code, ref)
		assert.Equal(t, denied.Body.String(), rec.Body.String(), ref)
		assert.NotContains(t, rec.Body.String(), wantReason, ref)
	}

	// The scoped by-id gate's 404 (not this route) carries no details.
	req := makeRequest(t, http.MethodGet, "/secrets/999", map[string]string{"id": "999"}, &UserContext{UserID: 1, ActorType: core.ActorTypeUser}, cs)
	rec := httptest.NewRecorder()
	handleScopedSecretPermissionRequest(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), rec, req, "secrets.read", "id", "")
	require.Equal(t, http.StatusNotFound, rec.Code)
	assert.NotContains(t, rec.Body.String(), "details")
}
