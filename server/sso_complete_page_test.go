package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
	httpServer "github.com/keyorixhq/keyorix/server/http"
)

// TestSSOCompleteURL_OpensTheSPAPage composes the two halves the SSO redirect
// depends on: ssoCompleteURL, which derives where the browser lands after an OIDC
// callback or SAML ACS, and the real router serving the SPA shell. A browser
// navigation to that URL must get the page, and the derived URL must sit off
// /auth/ (the router answers every unknown /auth/ path with a JSON 404, D-W2 (a)).
// The callback appends the completion values as the fragment, which a browser never
// sends. On main the URL is <origin>/auth/sso/complete and the navigation gets
// 404 application/json.
func TestSSOCompleteURL_OpensTheSPAPage(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	t.Cleanup(i18n.ResetForTesting)
	webDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<html>KEYORIX-SPA-SHELL</html>"), 0o600))
	cfg := &config.Config{}
	cfg.Server.HTTP.WebAssetsPath = webDir
	router, err := httpServer.NewRouter(cfg, newTestCoreService(t))
	require.NoError(t, err)
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.RequestURI)
		router.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	complete, err := ssoCompleteURL(srv.URL + "/auth/sso/corp/callback")
	require.NoError(t, err)
	u, err := url.Parse(complete)
	require.NoError(t, err)
	require.Equal(t, "/sso/complete", u.Path, "SSO completion URL %q", complete)
	require.False(t, strings.HasPrefix(u.Path, "/auth/"), "SSO completion URL %q is under /auth/", complete)

	// What the callback redirects to: the completion URL plus its fragment.
	landing := complete + "#expires_at=2026-12-31T12%3A00%3A00Z&return_to=%2Fsecrets"
	req, err := http.NewRequest(http.MethodGet, landing, nil)
	require.NoError(t, err)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	resp, err := srv.Client().Do(req)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, "GET %s: %s %s", u.Path, resp.Header.Get("Content-Type"), body)
	require.Contains(t, resp.Header.Get("Content-Type"), "text/html")
	require.Contains(t, string(body), "KEYORIX-SPA-SHELL", "GET %s did not serve the SPA page", u.Path)
	require.Equal(t, []string{"/sso/complete"}, seen, "the completion values must stay in the fragment")
}
