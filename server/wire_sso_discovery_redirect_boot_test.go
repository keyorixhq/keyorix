package main

// wire_sso_discovery_redirect_boot_test.go -- PILOT-OPS-DOCS-TAILS-2 item 1.
//
// docs/operator/startup-refusals.md has a row for the match text "refusing
// cross-host redirect to". That text comes from noDiscoveryCrossOriginRedirect
// (wire_sso.go), the redirect policy of the OIDC discovery client. This test
// boots the real binary against a discovery endpoint that redirects to another
// host and pins what an operator sees: the provider is skipped with that text in
// one log line and the server keeps running (it does not refuse to boot, and no
// request reaches the redirect target). wireHumanSSO documents the same rule:
// "a provider whose discovery fails is skipped with a warning rather than
// failing startup".

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestBoot_OIDCDiscoveryCrossHostRedirect_SkipsProviderAndKeepsRunning(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the server")
	}

	var targetHits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		http.NotFound(w, nil)
	}))
	defer target.Close()
	// A different port is a different host:port for the redirect policy.
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusFound)
	}))
	defer idp.Close()

	e := newEdgeInstall(t, buildServerBinary(t), true)
	cfgPath := e.dir + "/keyorix.yaml"
	raw, err := os.ReadFile(cfgPath) //nolint:gosec // test path
	if err != nil {
		t.Fatal(err)
	}
	sso := "\nsso:\n  enabled: true\n  providers:\n    - name: redir\n      issuer: \"" + idp.URL + "\"\n" +
		"      client_id: kx-test\n      client_secret: throwaway\n" +
		"      redirect_url: \"http://127.0.0.1/auth/sso/redir/callback\"\n"
	if err := os.WriteFile(cfgPath, append(raw, sso...), 0o600); err != nil {
		t.Fatal(err)
	}

	p := e.start("")
	t.Cleanup(func() { e.kill9(p) })
	// waitHealthy fails the test when the process exits before /health answers,
	// which is what a refusal to boot would look like.
	e.waitHealthy(p)
	if !p.alive() {
		t.Fatalf("the server exited after the discovery redirect:\n%s", e.logTail())
	}

	logged, err := os.ReadFile(e.log) //nolint:gosec // test path
	if err != nil {
		t.Fatal(err)
	}
	var line string
	for _, l := range strings.Split(string(logged), "\n") {
		if strings.Contains(l, `SSO provider "redir" discovery failed:`) {
			line = l
		}
	}
	if line == "" {
		t.Fatalf("no 'SSO provider \"redir\" discovery failed:' line in the log:\n%s", e.logTail())
	}
	for _, want := range []string{"refusing cross-host redirect to", "; skipping"} {
		if !strings.Contains(line, want) {
			t.Errorf("log line %q does not contain %q", line, want)
		}
	}
	if strings.Contains(string(logged), "Human SSO enabled") {
		t.Errorf("a provider whose discovery was redirected away must not be registered:\n%s", e.logTail())
	}
	if n := targetHits.Load(); n != 0 {
		t.Errorf("the redirect target received %d request(s); the policy must stop before following", n)
	}
}
