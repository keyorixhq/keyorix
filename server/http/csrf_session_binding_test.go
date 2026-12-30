package http

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The CSRF token is bound to the session (INFOSEC-WEB-CSRF-1, decision D-W4 a):
// these tests drive the real router the way a browser does.

func csrfTestServer(t *testing.T) (*httptest.Server, func() *httptest.Server) {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	t.Cleanup(i18n.ResetForTesting)
	cfg := &config.Config{Server: config.ServerConfig{HTTP: config.ServerInstanceConfig{Enabled: true, Port: "8080"}}}
	testCore := newTestCore(t)
	_ = createTestToken(t, testCore)
	// another builds a second router on the same storage: a restarted server
	// or a second replica.
	another := func() *httptest.Server {
		router, err := NewRouter(cfg, testCore)
		require.NoError(t, err)
		srv := httptest.NewServer(router)
		t.Cleanup(srv.Close)
		return srv
	}
	return another(), another
}

func csrfLoggedInClient(t *testing.T, baseURL string) *http.Client {
	t.Helper()
	client := newCookieClient(t)
	resp := loginViaHTTP(t, client, baseURL, "testadmin", "TestPassword123!")
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NotEmpty(t, csrfCookieValue(t, client, baseURL), "login must hand the browser a CSRF token")
	return client
}

func setCSRFCookieInJar(t *testing.T, client *http.Client, baseURL, value string) {
	t.Helper()
	u, err := url.Parse(baseURL)
	require.NoError(t, err)
	client.Jar.SetCookies(u, []*http.Cookie{{Name: "csrf_token", Value: value, Path: "/"}})
}

// csrfProfileUpdate sends a cookie-authenticated PUT /api/v1/auth/profile with
// token as X-CSRF-Token and returns the status.
func csrfProfileUpdate(t *testing.T, client *http.Client, baseURL, token string) int {
	t.Helper()
	body, err := json.Marshal(map[string]string{"display_name": "Test Admin", "email": "testadmin@example.com"})
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodPut, baseURL+"/api/v1/auth/profile", bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-CSRF-Token", token)
	}
	resp, err := client.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	return resp.StatusCode
}

// TestCSRF_TokenFromAnotherSessionRefused is the red/green test for F9: an
// attacker who holds a valid CSRF token of their OWN session and can plant a
// cookie for the host (sibling subdomain, plain-HTTP hop) sets it as the
// victim's csrf_token cookie and sends it as the header. Under plain
// double-submit the two agree and the request passed; bound to the session it
// is refused, on the /api/v1 group and on logout.
func TestCSRF_TokenFromAnotherSessionRefused(t *testing.T) {
	srv, _ := csrfTestServer(t)
	victim := csrfLoggedInClient(t, srv.URL)
	attacker := csrfLoggedInClient(t, srv.URL)
	attackerToken := csrfCookieValue(t, attacker, srv.URL)
	require.NotEqual(t, csrfCookieValue(t, victim, srv.URL), attackerToken)

	setCSRFCookieInJar(t, victim, srv.URL, attackerToken)
	assert.Equal(t, http.StatusForbidden, csrfProfileUpdate(t, victim, srv.URL, attackerToken),
		"a CSRF token minted for another session must be refused even when the cookie carries it too")

	setCSRFCookieInJar(t, victim, srv.URL, attackerToken)
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/auth/logout", nil)
	require.NoError(t, err)
	req.Header.Set("X-CSRF-Token", attackerToken)
	resp, err := victim.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "logout must refuse another session's token too")

	// The attacker's own token still works for the attacker: the refusal is the
	// binding, not a broken token.
	assert.Equal(t, http.StatusOK, csrfProfileUpdate(t, attacker, srv.URL, attackerToken))
}

// TestCSRF_SessionBoundLegitimateFlows: login, a mutating call with the right
// token, token refresh with the session, logout.
func TestCSRF_SessionBoundLegitimateFlows(t *testing.T) {
	srv, _ := csrfTestServer(t)
	client := csrfLoggedInClient(t, srv.URL)
	loginToken := csrfCookieValue(t, client, srv.URL)

	assert.Equal(t, http.StatusForbidden, csrfProfileUpdate(t, client, srv.URL, ""), "no header")
	assert.Equal(t, http.StatusOK, csrfProfileUpdate(t, client, srv.URL, loginToken), "right token")

	// Refresh rotates the session; the token follows it.
	resp, err := client.Post(srv.URL+"/auth/refresh", "application/json", nil)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	refreshed := csrfCookieValue(t, client, srv.URL)
	require.NotEqual(t, loginToken, refreshed, "a new session must come with a new token")
	assert.Equal(t, http.StatusForbidden, csrfProfileUpdate(t, client, srv.URL, loginToken), "the token of the replaced session")
	assert.Equal(t, http.StatusOK, csrfProfileUpdate(t, client, srv.URL, refreshed), "the token after refresh")

	req, err := http.NewRequest(http.MethodPost, srv.URL+"/auth/logout", nil)
	require.NoError(t, err)
	req.Header.Set("X-CSRF-Token", refreshed)
	resp, err = client.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Empty(t, csrfCookieValue(t, client, srv.URL), "logout clears the token")
}

// TestCSRF_TokenStableAcrossRestartAndReplicas: the key ring lives in storage,
// so a token minted by one server verifies on a restarted or second one, and
// that server does not hand out a different token.
func TestCSRF_TokenStableAcrossRestartAndReplicas(t *testing.T) {
	srv, another := csrfTestServer(t)
	client := csrfLoggedInClient(t, srv.URL)
	token := csrfCookieValue(t, client, srv.URL)

	second := another()
	// Same host (127.0.0.1), so the jar sends the cookies to the second server.
	assert.Equal(t, http.StatusOK, csrfProfileUpdate(t, client, second.URL, token))
	assert.Equal(t, token, csrfCookieValue(t, client, second.URL), "the second server must not replace a valid token")
}

// TestCSRF_PreUpgradeCookieRefreshedOnNextRequest: a browser that still holds
// the random double-submit value from before the upgrade is refused for a
// change, and its next response (any request) hands it the bound token, after
// which the change goes through. This is the "one reload" of the upgrade note.
func TestCSRF_PreUpgradeCookieRefreshedOnNextRequest(t *testing.T) {
	srv, _ := csrfTestServer(t)
	client := csrfLoggedInClient(t, srv.URL)
	bound := csrfCookieValue(t, client, srv.URL)

	legacy := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	setCSRFCookieInJar(t, client, srv.URL, legacy)
	assert.Equal(t, http.StatusForbidden, csrfProfileUpdate(t, client, srv.URL, legacy))
	assert.Equal(t, bound, csrfCookieValue(t, client, srv.URL), "the refused response already carries the bound token")

	setCSRFCookieInJar(t, client, srv.URL, legacy)
	resp, err := client.Get(srv.URL + "/api/v1/auth/profile")
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, bound, csrfCookieValue(t, client, srv.URL), "a plain GET refreshes the token")
	assert.Equal(t, http.StatusOK, csrfProfileUpdate(t, client, srv.URL, csrfCookieValue(t, client, srv.URL)))
}
