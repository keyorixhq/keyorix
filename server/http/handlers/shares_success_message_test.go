// shares_success_message_test.go — the share create / update success responses
// carry a sentence, not the translation key (#6125).
package handlers

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestShareSuccessMessages_AreSentencesNotKeys shares a secret and then updates
// the share through the handlers and asserts the `message` field of each
// response. Before #6125 both responses returned the raw i18n key
// ("SuccessSecretShared" / "SuccessShareUpdated") because neither key existed in
// en.json and i18n.T falls back to the key.
func TestShareSuccessMessages_AreSentencesNotKeys(t *testing.T) {
	cs, db := freshCoreS12WithAdmin(t)
	require.NoError(t, db.Create(&models.Project{ID: 1, Name: "default"}).Error)
	require.NoError(t, db.Create(&models.User{ID: 2, Username: "recip-msg-keys", Email: "recip-msg-keys@x.com", AccountState: "active"}).Error)
	require.NoError(t, db.Create(&models.UserRole{UserID: 2, RoleID: 1, ProjectID: 1}).Error)
	require.NoError(t, db.Create(&models.UserRole{UserID: 1, RoleID: 1, ProjectID: 1}).Error)
	require.NoError(t, db.Create(&models.SecretNode{ID: 400, Name: "msg-keys-secret", IsSecret: true, OwnerID: 1, ProjectID: 1}).Error)

	h, err := NewShareHandler(cs)
	require.NoError(t, err)

	// POST /api/v1/secrets/{id}/share
	req := withUserCtx(withChiParam(
		httptest.NewRequest(http.MethodPost, "/api/v1/secrets/400/share",
			strings.NewReader(`{"recipient_id": 2, "permission": "read"}`)),
		"id", "400",
	))
	w := httptest.NewRecorder()
	h.ShareSecret(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	created := decodeShareResponse(t, w)
	assert.Equal(t, "Secret shared successfully", created["message"],
		"docs/SECRET_SHARING_API.md section 1 documents this sentence")

	var rec models.ShareRecord
	require.NoError(t, db.Where("secret_id = ? AND recipient_id = ?", 400, 2).First(&rec).Error)

	// PUT /api/v1/shares/{id}
	shareID := strconv.FormatUint(uint64(rec.ID), 10)
	req = withUserCtx(withChiParam(
		httptest.NewRequest(http.MethodPut, "/api/v1/shares/"+shareID,
			strings.NewReader(`{"permission": "write"}`)),
		"id", shareID,
	))
	w = httptest.NewRecorder()
	h.UpdateSharePermission(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	updated := decodeShareResponse(t, w)
	msg, _ := updated["message"].(string)
	assert.NotEmpty(t, msg)
	assert.NotEqual(t, "SuccessShareUpdated", msg, "the response must not echo the i18n key")
	assert.Equal(t, "Share permission updated successfully", msg,
		"docs/SECRET_SHARING_API.md documents this sentence for PUT /api/v1/shares/{id}")
}
