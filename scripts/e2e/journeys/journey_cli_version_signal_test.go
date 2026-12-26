//go:build e2e

package journeys

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/keyorixhq/keyorix/scripts/e2e/harness"
)

// apiVersionHeader is the header the server sets on every response (ADR-108 Amendment 2).
const apiVersionHeader = "Keyorix-Api-Version"

// epochMode is what the proxy in front of the real server does to the API version header.
type epochMode struct {
	name   string
	values []string // nil deletes the header
	notice string   // the one stderr line must contain this; "" means no line at all
}

// headerlessAnswers counts proxied answers on which the real server sent no
// Keyorix-Api-Version. The proxy replaces the header either way (so the CLI side is judged on
// the modes alone); the journey asserts this count separately.
var headerlessAnswers atomic.Int64

// epochProxy is a reverse proxy in front of s that replaces the server's
// Keyorix-Api-Version with values (deleting it when values is nil). When missingPath is
// set, a request for that path is sent to a path the server has no route for, so the
// real router produces the real "missing route" answer.
func epochProxy(t *testing.T, s *harness.Server, values []string, missingPath string) *httptest.Server {
	t.Helper()
	target, err := url.Parse(s.BaseURL)
	if err != nil {
		t.Fatal(err)
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target) // no SetXForwarded: the server sees the same client as without the proxy
			if missingPath != "" && r.In.URL.Path == missingPath {
				r.Out.URL.Path = "/api/v1/cli-version-signal-no-such-route"
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if resp.Header.Get(apiVersionHeader) == "" {
				headerlessAnswers.Add(1)
			}
			resp.Header.Del(apiVersionHeader)
			for _, v := range values {
				resp.Header.Add(apiVersionHeader, v)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			t.Errorf("proxy: %v", err)
			w.WriteHeader(http.StatusTeapot)
		},
	}
	p := httptest.NewServer(rp)
	t.Cleanup(p.Close)
	return p
}

// runCLISplit runs the CLI and returns stdout, stderr and the exit code (-1 when it did
// not run).
func runCLISplit(cliBin string, env []string, args ...string) (stdout, stderr string, code int) {
	cmd := exec.Command(cliBin, args...) // #nosec G204 -- the journey's own built binary and fixed arguments
	cmd.Env = env
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	if ee, ok := errors.AsType[*exec.ExitError](err); ok {
		return so.String(), se.String(), ee.ExitCode()
	}
	if err != nil {
		return so.String(), se.String(), -1
	}
	return so.String(), se.String(), 0
}

// noticeLines returns the version notice lines in stderr.
func noticeLines(stderr string) []string {
	var out []string
	for line := range strings.SplitSeq(stderr, "\n") {
		if strings.Contains(line, "API version") {
			out = append(out, line)
		}
	}
	return out
}

var digitsRE = regexp.MustCompile(`[0-9]+`)

// TestJourney_CLIVersionSignal is CLI-VERSION-SIGNAL-1 end to end: the real CLI binary
// against a real server, through a proxy that makes the server's API epoch equal to the
// CLI's, higher, lower, absent or unreadable. For login, secret list, secret create,
// pat list and project list the exit code and stdout are the same in every mode, and
// stderr carries exactly one notice line naming the side to update in every mode but
// "equal" (none there). A route the server does not have is reported as such, naming
// the side, with exit 5.
//
// Red on main: main's CLI does not read the header (no notice in any mode) and reports a
// missing route as a bare "not found".
func TestJourney_CLIVersionSignal(t *testing.T) {
	serverBin, cliBin := harness.BuildBinaries(t)
	s := harness.StartServer(t, serverBin, harness.DBBackend{Name: "sqlite"})
	t.Cleanup(s.Close)

	const adminUser = "smoketestadmin"
	adminPw := harness.BootstrapAdminPassword

	// One password login (the per-IP login budget is 10 per 15 minutes), then TOTP on that
	// session; once MFA is active the session is no longer confined. The recovery codes pay
	// for one CLI login per mode without waiting for fresh TOTP steps.
	requireMFAEnrolmentPremise(t, s, adminUser, adminPw)
	adminToken := adminLogin(t, s, adminUser, adminPw)
	recoveryCodes, _ := activateMFA(t, s, adminToken, beginMFAEnrollment(t, s, adminToken), adminPw)

	modes := []epochMode{
		{"equal", []string{"1"}, ""},
		{"higher", []string{"2"}, "update the CLI"},
		{"lower", []string{"0"}, "update the server"},
		{"absent", nil, "does not report its API version"},
		{"unreadable", []string{"1", strings.Repeat("9", 4096)}, "cannot read"},
	}
	if len(recoveryCodes) < len(modes) {
		t.Fatalf("MFA activation returned %d recovery codes, need %d", len(recoveryCodes), len(modes))
	}

	// Fixtures, straight against the server: a project and one secret that `secret list
	// --search` finds in every mode.
	aEnv := adminEnv(s, adminToken)
	runCLI(t, cliBin, aEnv, "project", "create", "--name", "version-signal")
	projID := strconv.Itoa(projectID(t, s, adminToken, "version-signal"))
	runCLISecret(t, cliBin, aEnv, "listed-value", "secret", "create", "--name", "vs-listed", "--project", projID)

	type result struct {
		stdout string
		notice []string
		code   int
	}
	type step struct {
		name string
		run  func(m epochMode, i int, proxyURL string) (string, string, int)
	}
	steps := []step{
		{"login", func(m epochMode, i int, proxyURL string) (string, string, int) {
			env := withEnv(s.CLIEnv(), "KEYORIX_PASSWORD="+adminPw, "KEYORIX_MFA_CODE="+recoveryCodes[i])
			so, se, code := runCLISplit(cliBin, env, "login", "--server", proxyURL, "--username", adminUser)
			return strings.ReplaceAll(so, proxyURL, "<server>"), se, code
		}},
		{"secret list", func(_ epochMode, _ int, proxyURL string) (string, string, int) {
			return runCLISplit(cliBin, tokenEnvAt(s, proxyURL, adminToken), "secret", "list", "--project", projID, "--search", "vs-listed")
		}},
		{"secret create", func(m epochMode, _ int, proxyURL string) (string, string, int) {
			env := tokenEnvAt(s, proxyURL, adminToken)
			cmd := exec.Command(cliBin, "secret", "create", "--name", "vs-created-"+m.name, "--project", projID, "--from-file", "-") // #nosec G204 -- the journey's own built binary and fixed arguments
			cmd.Env = env
			cmd.Stdin = strings.NewReader("created-value")
			var so, se bytes.Buffer
			cmd.Stdout, cmd.Stderr = &so, &se
			code := 0
			if err := cmd.Run(); err != nil {
				code = -1
				if ee, ok := errors.AsType[*exec.ExitError](err); ok {
					code = ee.ExitCode()
				}
			}
			// The name and the new ID differ per mode by construction; nothing else may.
			out := strings.ReplaceAll(so.String(), "vs-created-"+m.name, "<name>")
			return digitsRE.ReplaceAllString(out, "N"), se.String(), code
		}},
		{"pat list", func(_ epochMode, _ int, proxyURL string) (string, string, int) {
			return runCLISplit(cliBin, tokenEnvAt(s, proxyURL, adminToken), "pat", "list")
		}},
		{"project list", func(_ epochMode, _ int, proxyURL string) (string, string, int) {
			return runCLISplit(cliBin, tokenEnvAt(s, proxyURL, adminToken), "project", "list")
		}},
	}

	results := map[string]map[string]result{} // step -> mode -> result
	for i, m := range modes {
		proxy := epochProxy(t, s, m.values, "")
		for _, st := range steps {
			so, se, code := st.run(m, i, proxy.URL)
			t.Logf("%s / %s: exit %d\n--- stdout ---\n%s--- stderr ---\n%s", st.name, m.name, code, so, se)
			if results[st.name] == nil {
				results[st.name] = map[string]result{}
			}
			results[st.name][m.name] = result{stdout: so, notice: noticeLines(se), code: code}
		}
	}

	if n := headerlessAnswers.Load(); n != 0 {
		t.Errorf("the real server sent %d answers without %s; it must send it on every response", n, apiVersionHeader)
	}

	for _, st := range steps {
		base := results[st.name]["equal"]
		if base.code != 0 {
			t.Errorf("%s against an equal epoch: exit %d, want 0", st.name, base.code)
		}
		for _, m := range modes {
			got := results[st.name][m.name]
			if got.code != base.code {
				t.Errorf("%s / %s: exit %d, want %d (the equal-epoch exit): a version must never change the outcome", st.name, m.name, got.code, base.code)
			}
			if got.stdout != base.stdout {
				t.Errorf("%s / %s: stdout differs from the equal-epoch run:\n%q\nwant\n%q", st.name, m.name, got.stdout, base.stdout)
			}
			switch {
			case m.notice == "" && len(got.notice) != 0:
				t.Errorf("%s / %s: matching epochs printed %q", st.name, m.name, got.notice)
			case m.notice != "" && (len(got.notice) != 1 || !strings.Contains(got.notice[0], m.notice)):
				t.Errorf("%s / %s: want exactly one stderr line containing %q, got %q", st.name, m.name, m.notice, got.notice)
			}
			for _, line := range got.notice {
				if strings.Contains(line, "9999") {
					t.Errorf("%s / %s: the raw header value reached the terminal: %q", st.name, m.name, line)
				}
			}
		}
	}

	t.Run("a route the server does not have names the side to update and exits 5", func(t *testing.T) {
		// The real server's own missing-route answer carries the header too (authenticated:
		// without a token the auth middleware answers 401 before routing).
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.BaseURL+"/api/v1/cli-version-signal-no-such-route", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+adminToken)
		resp, err := journeyClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound || resp.Header.Get(apiVersionHeader) == "" {
			t.Fatalf("missing route: HTTP %d, %s=%q; want 404 with the header", resp.StatusCode, apiVersionHeader, resp.Header.Get(apiVersionHeader))
		}

		for _, tc := range []struct {
			values []string
			want   string
		}{
			{[]string{"2"}, "update the CLI"},
			{[]string{"1"}, "update the server"},
			{nil, "update the server"},
		} {
			proxy := epochProxy(t, s, tc.values, "/api/v1/projects")
			so, se, code := runCLISplit(cliBin, tokenEnvAt(s, proxy.URL, adminToken), "project", "list")
			t.Logf("project list, missing route, header %v: exit %d\n--- stdout ---\n%s--- stderr ---\n%s", tc.values, code, so, se)
			if code != 5 {
				t.Errorf("header %v: exit %d, want 5 (not found)", tc.values, code)
			}
			if !strings.Contains(se, "the server does not know this command") || !strings.Contains(se, "Next step: "+tc.want) {
				t.Errorf("header %v: want the missing-route message naming %q, got:\n%s", tc.values, tc.want, se)
			}
		}

		// A real "not found" from a handler stays a plain not found.
		so, se, code := runCLISplit(cliBin, tokenEnvAt(s, s.BaseURL, adminToken), "secret", "get", "--id", "999999")
		t.Logf("secret get --id 999999: exit %d\n--- stdout ---\n%s--- stderr ---\n%s", code, so, se)
		if strings.Contains(se, "does not know this command") {
			t.Errorf("an absent secret was reported as a missing route:\n%s", se)
		}
	})
}

// tokenEnvAt is tokenEnv pointed at baseURL (the proxy) instead of the server itself.
func tokenEnvAt(s *harness.Server, baseURL, token string) []string {
	return append(s.CLIEnv(), "KEYORIX_SERVER="+baseURL, "KEYORIX_TOKEN="+token)
}
