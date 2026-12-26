package middleware

// auth_failure_budget_panic_refund_test.go -- AUTH-BUDGET-EXACT-1 (F2),
// REVIEW-6150-DEEP-2 L4: Admit reserves a token for every store lookup, so a
// lookup that panics (and is recovered further out) must hand that token
// back, as the gRPC interceptor's deferred refund does. Before, each such
// panic kept one token spent until it refilled at 1/s.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// panickingValidator panics inside the session-token store lookup.
type panickingValidator struct{ fakeValidator }

func (panickingValidator) ValidateSessionToken(context.Context, string) (*models.User, []string, error) {
	panic("store lookup panicked")
}

func TestHandleAuthRequest_PanickingLookupRefundsBudget(t *testing.T) {
	ResetTokenAuthFailureLimiterForTest()
	t.Cleanup(ResetTokenAuthFailureLimiterForTest)
	resetTokenCacheForTest(t)

	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	const remote = "198.51.100.79:4000"
	send := func(h http.Handler, token string) (code int, panicked bool) {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		req.RemoteAddr = remote
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr.Code, false
	}

	panicking := authenticationWithValidator(panickingValidator{}, nil)(ok)
	for i := range tokenAuthFailureBurst {
		_, panicked := send(panicking, "panic-token")
		require.True(t, panicked, "lookup %d must reach the panicking store", i)
	}

	// Every panicked lookup handed its token back: the full budget of wrong
	// tokens still gets the ordinary 401.
	failing := authenticationWithValidator(fakeValidator{}, nil)(ok)
	for i := range tokenAuthFailureBurst {
		code, _ := send(failing, "wrong-after-panic-"+string(rune('a'+i)))
		assert.Equal(t, http.StatusUnauthorized, code, "wrong token %d after %d panicked lookups", i, tokenAuthFailureBurst)
	}
}
