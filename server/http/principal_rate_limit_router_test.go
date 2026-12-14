package http

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
)

const principalRLPath = "/api/v1/auth/profile"

func principalRLRouter(t *testing.T, rl config.RateLimitConfig) (http.Handler, string) {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	t.Cleanup(i18n.ResetForTesting)
	cfg := &config.Config{}
	cfg.Server.HTTP.RateLimit = rl
	c := newTestCore(t)
	token := createTestToken(t, c)
	router, err := NewRouter(cfg, c)
	require.NoError(t, err)
	return router, "Bearer " + token
}

func principalRLGet(router http.Handler, path, ip, auth string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = ip + ":40000"
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

// With the default budget (50 requests/s, burst 100) one principal gets at least the
// default burst of 200s through the real router, then a 429 with Retry-After. The
// lower bound is exact; the upper bound allows for the few tokens the bucket refills
// while the requests run.
func TestPrincipalRateLimit_DefaultBudgetRejectsAfterBurstThroughRouter(t *testing.T) {
	router, auth := principalRLRouter(t, config.RateLimitConfig{
		Enabled:           true,
		RequestsPerSecond: config.DefaultHTTPRateLimitRequestsPerSecond,
		Burst:             config.DefaultHTTPRateLimitBurst,
	})

	first429 := -1
	for i := range 5 * config.DefaultHTTPRateLimitBurst {
		w := principalRLGet(router, principalRLPath, "198.51.100.40", auth)
		if w.Code == http.StatusTooManyRequests {
			assert.Equal(t, "1", w.Header().Get("Retry-After"))
			first429 = i
			break
		}
		require.Equal(t, http.StatusOK, w.Code, "request %d", i+1)
	}
	require.NotEqual(t, -1, first429, "no 429 after %d requests", 5*config.DefaultHTTPRateLimitBurst)
	assert.GreaterOrEqual(t, first429, config.DefaultHTTPRateLimitBurst, "the default burst of %d must be allowed first", config.DefaultHTTPRateLimitBurst)
}

// An explicit enabled: false (what config.Load produces for it) leaves the API
// unthrottled, however many requests one principal sends.
func TestPrincipalRateLimit_ExplicitlyDisabledNeverThrottlesThroughRouter(t *testing.T) {
	router, auth := principalRLRouter(t, config.RateLimitConfig{Enabled: false, RequestsPerSecond: 1, Burst: 1})

	for i := range 3 * config.DefaultHTTPRateLimitBurst {
		w := principalRLGet(router, principalRLPath, "198.51.100.41", auth)
		require.Equal(t, http.StatusOK, w.Code, "request %d", i+1)
	}
}

// Health, readiness, version, status and metrics stay outside the budget: with a
// budget of one request, none of them is ever answered 429, however often they are
// called.
func TestPrincipalRateLimit_UnlimitedEndpointsThroughRouter(t *testing.T) {
	router, _ := principalRLRouter(t, config.RateLimitConfig{Enabled: true, RequestsPerSecond: 1, Burst: 1})

	for _, path := range []string{"/health", "/readyz", "/api/v1/version", "/status", "/metrics"} {
		for i := range 20 {
			w := principalRLGet(router, path, "198.51.100.42", "")
			require.NotEqual(t, http.StatusTooManyRequests, w.Code, "%s request %d", path, i+1)
		}
	}
}

// An unauthenticated caller cannot spend an authenticated principal's bucket: its
// requests are refused by Authentication before the limiter runs, and the limiter's
// key for an authenticated request is the principal, not the address. The attacker
// and the principal share one source address here.
func TestPrincipalRateLimit_UnauthenticatedFloodDoesNotStarvePrincipalThroughRouter(t *testing.T) {
	const burst = 5
	router, auth := principalRLRouter(t, config.RateLimitConfig{Enabled: true, RequestsPerSecond: 1, Burst: burst})
	const ip = "198.51.100.43"

	for range 3 * burst {
		w := principalRLGet(router, principalRLPath, ip, "")
		require.NotEqual(t, http.StatusOK, w.Code, "an unauthenticated request must never succeed")
	}
	for i := range burst {
		w := principalRLGet(router, principalRLPath, ip, auth)
		require.Equal(t, http.StatusOK, w.Code, "authenticated request %d keeps the full budget", i+1)
	}
	w := principalRLGet(router, principalRLPath, ip, auth)
	require.Equal(t, http.StatusTooManyRequests, w.Code, "the budget itself is still enforced")
}
