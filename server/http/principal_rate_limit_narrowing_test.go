package http

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestPrincipalRateLimit_NarrowingNotBlockedByOwnReads is ADR-142 implementation
// PR 2: a caller who spent its whole per-principal budget on reads (429) can still
// revoke a token, because narrowing operations have their own bucket. The
// narrowing bucket is itself bounded (the budget still applies to it), and the
// reads stay refused: spending the narrowing bucket refills nothing.
func TestPrincipalRateLimit_NarrowingNotBlockedByOwnReads(t *testing.T) {
	const burst = 3
	router, auth := principalRLRouter(t, config.RateLimitConfig{Enabled: true, RequestsPerSecond: 1, Burst: burst})
	const ip = "198.51.100.44"

	revoke := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodDelete, "/api/v1/auth/tokens/999999", nil)
		req.RemoteAddr = ip + ":40000"
		req.Header.Set("Authorization", auth)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	for i := range burst {
		require.Equal(t, http.StatusOK, principalRLGet(router, principalRLPath, ip, auth).Code, "read %d", i+1)
	}
	require.Equal(t, http.StatusTooManyRequests, principalRLGet(router, principalRLPath, ip, auth).Code, "the read budget is spent")

	for i := range burst {
		w := revoke()
		require.NotEqual(t, http.StatusTooManyRequests, w.Code, "revoke %d must not be refused by the read budget: %s", i+1, w.Body.String())
	}
	require.Equal(t, http.StatusTooManyRequests, revoke().Code, "the narrowing bucket is itself bounded")
	require.Equal(t, http.StatusTooManyRequests, principalRLGet(router, principalRLPath, ip, auth).Code, "reads stay refused")
}
