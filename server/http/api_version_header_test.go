package http

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/version"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

// routerMissingRouteBody and routerMissingMethodBody are the bodies the router sends for an
// unmatched /api/ path and for a known path with a method it lacks. The thin CLI tells "this
// server does not know this command" apart from a handler's answer by matching them exactly
// (cli/internal/apiclient/route_missing.go), so both are pinned here.
const (
	routerMissingRouteBody  = `{"code":404,"error":"NotFound","message":"not found","success":false}`
	routerMissingMethodBody = `{"code":405,"error":"MethodNotAllowed","message":"method not allowed","success":false}`
)

// TestRouter_APIVersionHeaderOnErrorAnswers drives the real router: success, 401, the
// router's own 404 and 405 all carry Keyorix-Api-Version with the API epoch (ADR-108
// Amendment 2), and the 404 body for a missing route is the one the CLI matches.
func TestRouter_APIVersionHeaderOnErrorAnswers(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	t.Cleanup(i18n.ResetForTesting)
	c := newTestCore(t)
	token := createTestToken(t, c)
	cfg := &config.Config{Server: config.ServerConfig{HTTP: config.ServerInstanceConfig{Enabled: true, Port: "8080"}}}
	router, err := NewRouter(cfg, c)
	require.NoError(t, err)

	want := strconv.Itoa(version.APIVersion)
	// An unmatched /api/v1 path answers 401 to an anonymous caller (auth runs before
	// routing) and the router's 404 to an authenticated one, which is what the CLI sees.
	cases := []struct {
		method, path string
		auth         bool
		status       int
	}{
		{http.MethodGet, "/api/v1/version", false, http.StatusOK},
		{http.MethodGet, "/api/v1/secrets", false, http.StatusUnauthorized},
		{http.MethodGet, "/api/v1/no-such-route-cli-version-signal", false, http.StatusUnauthorized},
		{http.MethodGet, "/api/v1/no-such-route-cli-version-signal", true, http.StatusNotFound},
		{http.MethodDelete, "/api/v1/version", true, http.StatusMethodNotAllowed},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if tc.auth {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		router.ServeHTTP(rec, req)
		require.Equal(t, tc.status, rec.Code, "%s %s", tc.method, tc.path)
		got := rec.Header().Values(customMiddleware.APIVersionHeader)
		require.Equal(t, []string{want}, got, "%s %s: %s", tc.method, tc.path, customMiddleware.APIVersionHeader)
		switch tc.status {
		case http.StatusNotFound:
			require.Equal(t, routerMissingRouteBody, strings.TrimSpace(rec.Body.String()))
		case http.StatusMethodNotAllowed:
			require.Equal(t, routerMissingMethodBody, strings.TrimSpace(rec.Body.String()))
		}
	}
	// The header never carries the build version or commit.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/version", nil))
	if v := version.Version; v != "" && v != want {
		require.False(t, bytes.Contains([]byte(rec.Header().Get(customMiddleware.APIVersionHeader)), []byte(v)))
	}
}
