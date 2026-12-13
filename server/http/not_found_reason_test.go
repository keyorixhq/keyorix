package http

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The router's generic 404 (an unmatched path) carries no details, so a client that
// reads details.reason == "secret_not_found" as "the secret is gone" never reads it as
// that (INV-KSYNC-gone-only-on-server-reason). Not verified: other 404 sources.
func TestRouterNotFoundCarriesNoReason(t *testing.T) {
	w := httptest.NewRecorder()
	writeJSONNotFound(w)
	require.Equal(t, 404, w.Code)
	var b map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &b))
	assert.Equal(t, "NotFound", b["error"])
	assert.Equal(t, "not found", b["message"])
	assert.NotContains(t, b, "details")
}
