package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// INV-KSYNC-gone-only-on-server-reason (server half): the 404 that means "this secret
// does not exist (for you)" on GET /api/v1/secrets/by-name and GET /api/v1/secrets/{id}
// carries details.reason = "secret_not_found", additively: error, message and code keep
// their values. The k8s-sync agent reads a 404 as "the secret is gone" only with this
// reason. Not verified here: the middleware's own "Resource not found" 404 for a human
// with a global grant (a different message, the same reason since #5595; verified by
// TestScopedSecretIDNotFoundCarriesReason in server/middleware), and the router's generic 404
// (TestRouterNotFoundCarriesNoReason in server/http).

type notFoundBody struct {
	Error   string         `json:"error"`
	Message string         `json:"message"`
	Code    int            `json:"code"`
	Details map[string]any `json:"details"`
}

func decodeNotFound(t *testing.T, w *httptest.ResponseRecorder) notFoundBody {
	t.Helper()
	require.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
	var b notFoundBody
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &b))
	return b
}

func TestSecretNotFound404CarriesReason(t *testing.T) {
	h := newSecretHandlerS4(t)

	t.Run("by-name", func(t *testing.T) {
		r := withMachineCtxS10(httptest.NewRequest(http.MethodGet, "/?name=no-such-secret-xyz&project_id=1&environment_id=1", nil))
		w := httptest.NewRecorder()
		h.GetSecretByName(w, r)
		b := decodeNotFound(t, w)
		assert.Equal(t, "NotFound", b.Error)
		assert.Equal(t, "Secret not found", b.Message)
		assert.Equal(t, 404, b.Code)
		assert.Equal(t, map[string]any{"reason": "secret_not_found"}, b.Details)
	})

	t.Run("get by id", func(t *testing.T) {
		r := withChiParam(withMachineCtxS10(httptest.NewRequest(http.MethodGet, "/?include_value=true", nil)), "id", "99999")
		w := httptest.NewRecorder()
		h.GetSecret(w, r)
		b := decodeNotFound(t, w)
		assert.Equal(t, "NotFound", b.Error)
		assert.Equal(t, "Secret not found", b.Message)
		assert.Equal(t, 404, b.Code)
		assert.Equal(t, map[string]any{"reason": "secret_not_found"}, b.Details)
	})
}
