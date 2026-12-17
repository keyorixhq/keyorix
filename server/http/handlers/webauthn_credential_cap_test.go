package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
)

// #5670: the passkey cap and the label length answer with a clear, non-5xx status
// and a fixed message (no other user's data), also when wrapped by a caller.
// Without the mapping both fall to the generic 400 "invalid ..." text, which this
// test (status 409 and the stated messages) fails.
func TestWriteWebAuthnErr_CredentialLimitAndNameLength(t *testing.T) {
	h := &AuthHandler{}

	w := httptest.NewRecorder()
	h.writeWebAuthnErr(w, fmt.Errorf("finish: %w", core.ErrWebAuthnCredentialLimit))
	assert.Equal(t, http.StatusConflict, w.Code)
	assert.Contains(t, w.Body.String(), "passkey limit reached")
	assert.NotContains(t, w.Body.String(), "finish:", "the wrapping context must not reach the client")

	w = httptest.NewRecorder()
	h.writeWebAuthnErr(w, core.ErrWebAuthnCredentialNameTooLong)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), fmt.Sprintf("at most %d characters", core.MaxWebAuthnCredentialNameRunes))
	assert.False(t, strings.Contains(w.Body.String(), "internal"))
	require.Less(t, w.Code, 500)
}
