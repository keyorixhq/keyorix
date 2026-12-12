package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
)

// CORE-ERRORS-TAILS-1 item 2: the siblings of unlock (PILOT-RUN-TAILS-1, #5296) still
// answered 500 for id 0 because core's shared account-state write returned an untyped
// "user ID is required". It is a refusal of the request, typed core.ErrValidation, so
// each endpoint answers 400 ValidationError.
func TestAccountStateEndpoints_ZeroIDIsValidationRefusal(t *testing.T) {
	uh, cs, _ := freshUserHandlerS12(t)

	endpoints := []struct {
		name   string
		core   func() error
		handle func(http.ResponseWriter, *http.Request)
	}{
		{"suspend", func() error { return cs.SuspendUser(t.Context(), 1, 0) }, uh.SuspendUser},
		{"reactivate", func() error { return cs.ReactivateUser(t.Context(), 1, 0) }, uh.ReactivateUser},
		{"require-password-reset", func() error { return cs.RequirePasswordReset(t.Context(), 1, 0) }, uh.RequirePasswordReset},
	}
	for _, ep := range endpoints {
		t.Run(ep.name, func(t *testing.T) {
			require.ErrorIs(t, ep.core(), core.ErrValidation)

			r := withChiParam(withUserCtx(httptest.NewRequest(http.MethodPost, "/api/v1/users/0/"+ep.name, nil)), "id", "0")
			w := httptest.NewRecorder()
			ep.handle(w, r)
			assert.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
			assert.Contains(t, w.Body.String(), "ValidationError")
		})
	}
}
