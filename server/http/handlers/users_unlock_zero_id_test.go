package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
)

// PILOT-RUN-TAILS-1 item 5 (#5296): POST /users/0/unlock answered 500 because
// core.UnlockUser returned an untyped error for id 0. It is a refusal of the
// request, typed core.ErrValidation like DeleteUser and RestoreUser, so the
// handler answers 400 ValidationError.
func TestUnlockUser_ZeroIDIsValidationRefusal(t *testing.T) {
	uh, cs, _ := freshUserHandlerS12(t)

	err := cs.UnlockUser(t.Context(), 1, 0)
	require.ErrorIs(t, err, core.ErrValidation)

	r := withChiParam(withUserCtx(httptest.NewRequest(http.MethodPost, "/api/v1/users/0/unlock", nil)), "id", "0")
	w := httptest.NewRecorder()
	uh.UnlockUser(w, r)
	assert.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
	assert.Contains(t, w.Body.String(), "ValidationError")
}
