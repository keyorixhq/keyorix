// webauthn_credentials_isolation_test.go — GET /api/v1/auth/webauthn/credentials gap:
// core.ListWebAuthnCredentials is a thin passthrough to storage.ListWebAuthnCredentials,
// which filters `WHERE user_id = ?` (internal/storage/store/local_webauthn.go) -- correct
// by inspection, but nothing drove the real handler end-to-end against two real users to
// prove the isolation, unlike the SCIM Users/Groups reads (TestSCIM_OwnershipMatrix,
// scim_ownership_matrix_test.go) or the credential-by-id read (#307,
// GetWebAuthnCredentialByCredID, scoped the same way). This closes that gap: two seeded
// users each own one credential; each caller's list must contain only their own and never
// the other's, an unauthenticated caller is refused with neither name in the body, and the
// read changes no row.
package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// newWebAuthnIsolationWorld seeds two users, each with one credential of their own,
// and returns the handler plus the raw db (for the no-write snapshot) and both user ids.
func newWebAuthnIsolationWorld(t *testing.T) (h *AuthHandler, db *gorm.DB, aliceID, bobID uint) {
	t.Helper()
	db = openHandlerTestDB(t)
	require.NoError(t, db.AutoMigrate(&models.WebAuthnCredential{}))

	users := []models.User{
		{Username: "alice", UsernameFolded: "alice", Email: "alice@test.example", EmailFolded: "alice@test.example", DisplayName: "Alice", IsActive: true, AccountState: "active"},
		{Username: "bob", UsernameFolded: "bob", Email: "bob@test.example", EmailFolded: "bob@test.example", DisplayName: "Bob", IsActive: true, AccountState: "active"},
	}
	for i := range users {
		require.NoError(t, db.Create(&users[i]).Error)
	}
	aliceID, bobID = users[0].ID, users[1].ID

	require.NoError(t, db.Create(&models.WebAuthnCredential{
		UserID: aliceID, CredentialID: []byte("alice-cred-1"), Name: "Alice's YubiKey",
	}).Error)
	require.NoError(t, db.Create(&models.WebAuthnCredential{
		UserID: bobID, CredentialID: []byte("bob-cred-1"), Name: "Bob's MacBook Touch ID",
	}).Error)

	h = NewAuthHandler(core.NewKeyorixCore(store.NewLocalStorage(db)), false)
	return h, db, aliceID, bobID
}

// listWebAuthnCreds drives the real handler and returns the status plus the "name"
// field of every credential in the response body (nil on a non-200).
func listWebAuthnCreds(t *testing.T, h *AuthHandler, userID uint, username string) (status int, names []string) {
	t.Helper()
	req := withUserCtxID(httptest.NewRequest(http.MethodGet, "/api/v1/auth/webauthn/credentials", nil), userID, username)
	w := httptest.NewRecorder()
	h.ListWebAuthnCredentials(w, req)
	if w.Code != http.StatusOK {
		return w.Code, nil
	}
	var env struct {
		Data []struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env))
	for _, c := range env.Data {
		names = append(names, c.Name)
	}
	return w.Code, names
}

func TestListWebAuthnCredentials_Isolation(t *testing.T) {
	h, _, aliceID, bobID := newWebAuthnIsolationWorld(t)

	status, aliceNames := listWebAuthnCreds(t, h, aliceID, "alice")
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, []string{"Alice's YubiKey"}, aliceNames, "alice's list must contain only her own credential")

	status, bobNames := listWebAuthnCreds(t, h, bobID, "bob")
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, []string{"Bob's MacBook Touch ID"}, bobNames, "bob's list must contain only his own credential")
}

// TestListWebAuthnCredentials_Unauthenticated_NoLeak is already covered for the status
// (TestListWebAuthnCredentials_NoUserCtx_S13 and others) -- this adds the body check: an
// unauthenticated response must carry neither credential's name.
func TestListWebAuthnCredentials_Unauthenticated_NoLeak(t *testing.T) {
	h, _, _, _ := newWebAuthnIsolationWorld(t)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/webauthn/credentials", nil)
	w := httptest.NewRecorder()
	h.ListWebAuthnCredentials(w, req)
	require.Equal(t, http.StatusUnauthorized, w.Code)
	body := w.Body.String()
	assert.NotContains(t, body, "YubiKey")
	assert.NotContains(t, body, "Touch ID")
}

// TestListWebAuthnCredentials_NoWrite: a GET must change no credential row -- for
// either caller, and for the unauthenticated case too.
func TestListWebAuthnCredentials_NoWrite(t *testing.T) {
	h, db, aliceID, bobID := newWebAuthnIsolationWorld(t)

	snapshot := func() []models.WebAuthnCredential {
		var rows []models.WebAuthnCredential
		require.NoError(t, db.Order("id").Find(&rows).Error)
		return rows
	}
	before := snapshot()

	_, _ = listWebAuthnCreds(t, h, aliceID, "alice")
	_, _ = listWebAuthnCreds(t, h, bobID, "bob")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/webauthn/credentials", nil)
	h.ListWebAuthnCredentials(httptest.NewRecorder(), req)

	assert.Equal(t, before, snapshot(), "listing credentials (authenticated or not) must not change any row")
}
