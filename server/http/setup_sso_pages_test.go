package http

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
)

// D-W2 (a): the setup page lives at /setup and the setup token rides in the URL
// fragment (<base_url>/setup#<token>), which a browser never sends. These tests
// drive the real router behind an httptest.Server with the SPA shell on disk, the
// way a browser opens the e-mailed link, and record every request target the
// server sees: the token must never be in one. The SSO half (/sso/complete) is in
// server/sso_complete_page_test.go, next to the code that derives that URL.

const spaShellMarker = "KEYORIX-SPA-SHELL"

// F14's budget for setup lookups, stated here rather than read from router.go's
// constants so the test pins the agreed numbers: 20 failed lookups per address,
// then 429, then one more every 3 s.
const (
	f14Burst  = 20
	f14Refill = 3 * time.Second
)

// pageEnv is the real router with an SPA shell, behind a server that records the
// request target (path and query) of every request it receives.
type pageEnv struct {
	core    *core.KeyorixCore
	adminID uint
	srv     *httptest.Server
	mu      sync.Mutex
	seen    []string
	mail    atomic.Int64
}

func newPageEnv(t *testing.T) *pageEnv {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	t.Cleanup(i18n.ResetForTesting)
	webDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<html>"+spaShellMarker+"</html>"), 0o600))
	cfg := &config.Config{}
	cfg.Server.HTTP.WebAssetsPath = webDir
	e := &pageEnv{core: newTestCore(t)}
	router, err := NewRouter(cfg, e.core)
	require.NoError(t, err)
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.seen = append(e.seen, r.RequestURI)
		e.mu.Unlock()
		router.ServeHTTP(w, r)
	}))
	t.Cleanup(e.srv.Close)
	// Out-of-band delivery: core hands the absolute link back, built on this server.
	e.core.SetCredentialDelivery(nil, e.srv.URL)
	e.core.SetBootstrapToken("pages-bootstrap-token-0123456789")
	boot, err := e.core.BootstrapSystem(context.Background(), &core.BootstrapRequest{
		Username: "pagesadmin", Email: "pagesadmin@example.com", Password: "TestPassword123!",
		DisplayName: "Pages Admin", Token: "pages-bootstrap-token-0123456789",
	})
	require.NoError(t, err)
	e.adminID = boot.User.ID
	return e
}

// issueLink creates a user with a setup link through core's real issuing path and
// returns the link exactly as an admin or the e-mail would hand it out.
func (e *pageEnv) issueLink(t *testing.T) string {
	t.Helper()
	n := e.mail.Add(1)
	_, res, err := e.core.CreateUserWithSetupLink(context.Background(), &core.CreateUserRequest{
		Username:    fmt.Sprintf("pages-invitee-%d", n),
		Email:       fmt.Sprintf("pages-invitee-%d@example.com", n),
		DisplayName: "Pages Invitee",
	}, e.adminID, false)
	require.NoError(t, err)
	require.NotEmpty(t, res.LinkForAdmin)
	return res.LinkForAdmin
}

// open is a browser navigation: GET with Accept: text/html. Go's client, like a
// browser, never sends the fragment.
func (e *pageEnv) open(t *testing.T, target string) (int, string, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, target, nil)
	require.NoError(t, err)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	return e.do(t, req)
}

// describe is the page's own call: POST /auth/setup/describe with the token in the
// body, from the given client address.
func (e *pageEnv) describe(t *testing.T, addr, token string) (int, string) {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"token": token})
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+"/auth/setup/describe", strings.NewReader(string(b)))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	if addr != "" {
		// The budget keys on RemoteAddr; drive the router directly for a chosen one.
		r := httptest.NewRequest(http.MethodPost, "/auth/setup/describe", strings.NewReader(string(b)))
		r.RemoteAddr = addr + ":40000"
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		e.srv.Config.Handler.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	code, _, body := e.do(t, req)
	return code, body
}

func (e *pageEnv) do(t *testing.T, req *http.Request) (int, string, string) {
	t.Helper()
	resp, err := e.srv.Client().Do(req)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Content-Type"), string(body)
}

func (e *pageEnv) targets() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.seen...)
}

// TestSetupLink_OpensTheSetupPageWithTheTokenOnlyInTheFragment opens a real issued
// link the way a browser does, then makes the page's describe call. The link must be
// <base_url>/setup#<token>; the navigation must get the SPA shell; describe must
// answer 200 for the token posted in the body; and no request target the server saw
// may contain the token. On main the link is /auth/setup/<token>: the token is in the
// path and the navigation gets a JSON answer, not the page.
func TestSetupLink_OpensTheSetupPageWithTheTokenOnlyInTheFragment(t *testing.T) {
	e := newPageEnv(t)
	link := e.issueLink(t)

	u, err := url.Parse(link)
	require.NoError(t, err)
	token := u.Fragment
	require.Equal(t, "/setup", u.Path, "setup link %q: the page must be /setup", link)
	require.NotEmpty(t, token, "setup link %q: the token must be the fragment", link)
	require.Empty(t, u.RawQuery, "setup link %q: no query", link)
	require.NotContains(t, u.EscapedPath(), token, "setup link %q: the token is in the path", link)

	code, ctype, body := e.open(t, link)
	require.Equal(t, http.StatusOK, code, "GET %s: %s %s", u.Path, ctype, body)
	require.Contains(t, ctype, "text/html")
	require.Contains(t, body, spaShellMarker, "GET %s did not serve the SPA page", u.Path)

	code, body = e.describe(t, "", token)
	require.Equal(t, http.StatusOK, code, body)
	var got struct {
		Data struct {
			Purpose string `json:"purpose"`
			Email   string `json:"email"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &got), body)
	require.Contains(t, got.Data.Email, "@example.com", body)
	require.NotContains(t, body, token, "describe echoed the token")

	seen := e.targets()
	require.Len(t, seen, 2, "requests the server saw: %q", seen)
	for _, rt := range seen {
		require.NotContains(t, rt, token, "the token reached the server in a request target: %q", rt)
	}
}

// TestSetupLink_OldAuthPathsAreGone: the old page URL /auth/setup/<token> no longer
// describes the token (JSON 404, the /auth/ catch-all, for a browser and an API
// client alike), and the old SSO page URL /auth/sso/complete is not a page either.
// The token stays live: describe still answers 200. On main GET /auth/setup/<token>
// is the describe route and answers 200 with the invitee's e-mail.
func TestSetupLink_OldAuthPathsAreGone(t *testing.T) {
	e := newPageEnv(t)
	link := e.issueLink(t)
	u, err := url.Parse(link)
	require.NoError(t, err)
	token := u.Fragment
	if token == "" { // main's link shape: the token is the last path segment
		token = u.Path[strings.LastIndex(u.Path, "/")+1:]
	}

	for _, old := range []string{"/auth/setup/" + token, "/auth/sso/complete"} {
		code, ctype, body := e.open(t, e.srv.URL+old)
		require.Equal(t, http.StatusNotFound, code, "GET %s: %s %s", old, ctype, body)
		require.Contains(t, ctype, "application/json", "GET %s", old)
		require.NotContains(t, body, spaShellMarker, "GET %s served the page", old)
		require.NotContains(t, body, "@example.com", "GET %s described the token", old)
	}

	code, body := e.describe(t, "", token)
	require.Equal(t, http.StatusOK, code, "the link must still be live: %s", body)
}

// TestSetupDescribe_FailedLookupsThrottledPerAddress is F14: from one address,
// f14Burst (20) dead-token lookups answer 410, the next answers 429
// without reaching the lookup, and a malformed body counts the same; another address
// is unaffected. After f14Refill (3 s) one more failed lookup is
// admitted, then 429 again. On main the route does not exist (and its GET
// predecessor had no budget: 300 probes, 300 answers 410).
func TestSetupDescribe_FailedLookupsThrottledPerAddress(t *testing.T) {
	e := newPageEnv(t)
	dead := "kx_setup_" + strings.Repeat("0", 43)

	for i := range f14Burst {
		if code, body := e.describe(t, "198.51.100.30", dead); code != http.StatusGone {
			t.Fatalf("dead token %d: status %d, want 410 (%s)", i+1, code, body)
		}
	}
	if code, body := e.describe(t, "198.51.100.30", dead); code != http.StatusTooManyRequests {
		t.Fatalf("dead token past the budget: status %d, want 429 (%s)", code, body)
	}
	// A live token from the spent address is refused too: the budget is spent.
	if code, _ := e.describe(t, "198.51.100.30", tokenOf(t, e.issueLink(t))); code != http.StatusTooManyRequests {
		t.Fatalf("spent address: status %d, want 429", code)
	}

	// Malformed lookups spend a budget as well.
	for i := range f14Burst {
		r := httptest.NewRequest(http.MethodPost, "/auth/setup/describe", strings.NewReader("{"))
		r.RemoteAddr = "198.51.100.31:40000"
		w := httptest.NewRecorder()
		e.srv.Config.Handler.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("malformed %d: status %d, want 400", i+1, w.Code)
		}
	}
	if code, _ := e.describe(t, "198.51.100.31", dead); code != http.StatusTooManyRequests {
		t.Fatalf("after malformed lookups: status %d, want 429", code)
	}

	// Another address has its own budget.
	if code, _ := e.describe(t, "198.51.100.32", dead); code != http.StatusGone {
		t.Fatalf("other address: status %d, want 410", code)
	}

	time.Sleep(f14Refill)
	if code, _ := e.describe(t, "198.51.100.30", dead); code != http.StatusGone {
		t.Fatalf("after one refill period: status %d, want 410 (one more lookup admitted)", code)
	}
	if code, _ := e.describe(t, "198.51.100.30", dead); code != http.StatusTooManyRequests {
		t.Fatalf("second lookup after one refill period: status %d, want 429", code)
	}
}

// TestSetupDescribe_LiveTokenNeverSpendsTheBudget: a caller holding a live link is
// never throttled by describe, however often the page reloads, and those successes
// leave the full failure budget in place. On main the route does not exist.
func TestSetupDescribe_LiveTokenNeverSpendsTheBudget(t *testing.T) {
	e := newPageEnv(t)
	token := tokenOf(t, e.issueLink(t))
	for i := range 3 * f14Burst {
		if code, body := e.describe(t, "198.51.100.40", token); code != http.StatusOK {
			t.Fatalf("live describe %d: status %d, want 200 (%s)", i+1, code, body)
		}
	}
	dead := "kx_setup_" + strings.Repeat("1", 43)
	for i := range f14Burst {
		if code, _ := e.describe(t, "198.51.100.40", dead); code != http.StatusGone {
			t.Fatalf("dead token %d after live lookups: status %d, want 410", i+1, code)
		}
	}
}

// tokenOf takes the token from an issued link: the fragment, or on main's shape the
// last path segment.
func tokenOf(t *testing.T, link string) string {
	t.Helper()
	u, err := url.Parse(link)
	require.NoError(t, err)
	if u.Fragment != "" {
		return u.Fragment
	}
	return u.Path[strings.LastIndex(u.Path, "/")+1:]
}
