package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// #5714: the three authenticated WebAuthn handlers read their body with the
// strict decoder under the 64 KiB cap (decodeStrictLoginJSON), like the login
// handlers (#5683, #5699): bytes after the JSON value, or a body over the cap,
// are a 400 before anything is evaluated. Each test first sends the same body
// clean and requires it to get PAST the decoder (an answer other than
// errInvalidRequestBody), so a tail refusal is the decoder's and not some
// other check's.
//
// Not verified: the registration and re-auth ceremonies themselves (no
// authenticator in this fixture); the delete leg proves the state change.

var strictBodyRefusedTails = []string{" x", "{}", " {", "\x00", strings.Repeat(" ", 70000)}

func requireBodyRefused(t *testing.T, rr *httptest.ResponseRecorder, what string) {
	t.Helper()
	require.Equal(t, http.StatusBadRequest, rr.Code, "%s: %s", what, rr.Body.String())
	require.Contains(t, rr.Body.String(), errInvalidRequestBody, what)
}

func requireBodyDecoded(t *testing.T, rr *httptest.ResponseRecorder, what string) {
	t.Helper()
	require.NotContains(t, rr.Body.String(), errInvalidRequestBody, "%s: the clean body must get past the decoder (code %d)", what, rr.Code)
}

func TestFinishWebAuthnRegistrationRefusesTrailingBody_5714(t *testing.T) {
	h, _, _ := setupMFAReauthTest(t)
	obj := fmt.Sprintf(`{"webauthn_session":"s","password":%q,"credential":{}}`, reauthTestPassword)
	send := func(body string) *httptest.ResponseRecorder {
		r := withUserContext(httptest.NewRequest(http.MethodPost, "/api/v1/auth/webauthn/register/finish", strings.NewReader(body)), 1)
		rr := httptest.NewRecorder()
		h.FinishWebAuthnRegistration(rr, r)
		return rr
	}
	for _, tail := range []string{"", " \n\t"} {
		requireBodyDecoded(t, send(obj+tail), fmt.Sprintf("clean tail %q", tail))
	}
	for _, tail := range strictBodyRefusedTails {
		requireBodyRefused(t, send(obj+tail), fmt.Sprintf("tail %.8q", tail))
	}
}

func TestDeleteWebAuthnCredentialRefusesTrailingBody_5714(t *testing.T) {
	h, _, db := setupMFAReauthTest(t)
	seed := func() string {
		t.Helper()
		require.NoError(t, db.Unscoped().Where("user_id = ?", 1).Delete(&models.WebAuthnCredential{}).Error)
		blob, _ := json.Marshal(webauthn.Credential{ID: []byte("cred-1")})
		cred := models.WebAuthnCredential{UserID: 1, CredentialID: []byte("cred-1"), Name: "test key", CredentialBlob: blob}
		require.NoError(t, db.Create(&cred).Error)
		return fmt.Sprint(cred.ID)
	}
	count := func() int64 {
		var n int64
		require.NoError(t, db.Model(&models.WebAuthnCredential{}).Count(&n).Error)
		return n
	}
	send := func(id, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodDelete, "/api/v1/auth/webauthn/credentials/"+id, strings.NewReader(body))
		r = withChiParams(withUserContext(r, 1), map[string]string{"id": id})
		rr := httptest.NewRecorder()
		h.DeleteWebAuthnCredential(rr, r)
		return rr
	}
	obj := fmt.Sprintf(`{"password":%q}`, reauthTestPassword)
	for _, tail := range []string{"", " \n\t"} {
		rr := send(seed(), obj+tail)
		require.Equal(t, http.StatusOK, rr.Code, "control tail %q: %s", tail, rr.Body.String())
		require.Zero(t, count(), "control tail %q: the clean request deletes the passkey", tail)
	}
	for _, tail := range strictBodyRefusedTails {
		requireBodyRefused(t, send(seed(), obj+tail), fmt.Sprintf("tail %.8q", tail))
		assert.Equal(t, int64(1), count(), "tail %.8q: a refused body must not delete the passkey", tail)
	}
	// An empty body is still not a bad request: it fails the re-auth check.
	requireBodyDecoded(t, send(seed(), ""), "empty body")
	assert.Equal(t, int64(1), count())
}

func TestFinishWebAuthnReauthRefusesTrailingBody_5714(t *testing.T) {
	h, _, _ := setupMFAReauthTest(t)
	obj := fmt.Sprintf(`{"webauthn_session":"s","credential":%s}`, fedAssertion())
	send := func(body string) *httptest.ResponseRecorder {
		r := withUserContext(httptest.NewRequest(http.MethodPost, "/api/v1/auth/webauthn/reauth/finish", strings.NewReader(body)), 1)
		rr := httptest.NewRecorder()
		h.FinishWebAuthnReauth(rr, r)
		return rr
	}
	for _, tail := range []string{"", " \n\t"} {
		requireBodyDecoded(t, send(obj+tail), fmt.Sprintf("clean tail %q", tail))
	}
	for _, tail := range strictBodyRefusedTails {
		requireBodyRefused(t, send(obj+tail), fmt.Sprintf("tail %.8q", tail))
	}
}
