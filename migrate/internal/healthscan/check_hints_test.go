package healthscan

import (
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
)

// denyingClient serves sys/auth with one AppRole mount and answers 403 on every other path.
func denyingClient(t *testing.T) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/sys/auth" {
			_, _ = w.Write([]byte(`{"data":{"approle/":{"type":"approle"}}}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
	}))
	t.Cleanup(srv.Close)
	return &Client{addr: srv.URL, token: "t", hc: srv.Client()}
}

// hintCase is one of the three scan checks a real server (OpenBao v2.7.4, #6105) refused with the
// shipped policy: sys/audit and auth/token/accessors need "sudo" on top of read/list, and the LIST
// of AppRole roles needs the trailing slash.
type hintCase struct {
	name       string
	run        func(*testing.T) Result
	wantReason string   // what the Reason must tell the operator is missing
	wantLine   string   // the stanza the hint must print
	staleLine  string   // the stanza the old hint printed, which changes nothing
	grantPath  string   // the path the shipped policy file must grant
	grantCaps  []string // with these capabilities
}

func hintCases() []hintCase {
	return []hintCase{
		{"audit-devices",
			func(t *testing.T) Result { return checkAuditDevices(t.Context(), denyingClient(t)) },
			`"sudo"`, `path "sys/audit" { capabilities = ["read", "sudo"] }`,
			`path "sys/audit" { capabilities = ["read"] }`, "sys/audit", []string{"read", "sudo"}},
		{"token-accessor-count",
			func(t *testing.T) Result { return checkTokenAccessorCount(t.Context(), denyingClient(t)) },
			`"sudo"`, `path "auth/token/accessors" { capabilities = ["list", "sudo"] }`,
			`path "auth/token/accessors" { capabilities = ["list"] }`, "auth/token/accessors", []string{"list", "sudo"}},
		{"approle-secret-id-hygiene",
			func(t *testing.T) Result { return checkAppRoleSecretIDHygiene(t.Context(), denyingClient(t)) },
			"trailing slash", `path "auth/approle/role/" { capabilities = ["list"] }`,
			`path "auth/approle/role" { capabilities = ["list"] }`, "auth/approle/role/", []string{"list"}},
	}
}

// TestDeniedHint_NamesTheMissingCapability: the hint for a 403 on each of the three paths names
// the capability or path form that is actually missing, not the stanza the policy already holds.
func TestDeniedHint_NamesTheMissingCapability(t *testing.T) {
	for _, tc := range hintCases() {
		t.Run(tc.name, func(t *testing.T) {
			res := tc.run(t)
			nc := res.NotChecked
			if nc == nil {
				t.Fatalf("a 403 must be NotChecked, got %+v", res)
			}
			if nc.PolicyLine == tc.staleLine {
				t.Fatalf("hint %q repeats the stanza the shipped policy already contains", nc.PolicyLine)
			}
			if nc.PolicyLine != tc.wantLine {
				t.Fatalf("PolicyLine = %q, want %q", nc.PolicyLine, tc.wantLine)
			}
			if !strings.Contains(nc.Reason, tc.wantReason) {
				t.Fatalf("Reason = %q, want it to name %s", nc.Reason, tc.wantReason)
			}
			if got := policyLineSuffix(nc.PolicyLine); !strings.Contains(got, tc.wantLine) {
				t.Fatalf("rendered hint %q lacks %q", got, tc.wantLine)
			}
		})
	}
}

// TestShippedPolicyGrantsWhatTheHintsAsk: the shipped healthscan-policy.hcl must hold a stanza that
// grants what each hint names. Without this the two drift apart (#6105: the file said read/list,
// the server needed sudo).
func TestShippedPolicyGrantsWhatTheHintsAsk(t *testing.T) {
	raw, err := os.ReadFile("../../healthscan-policy.hcl")
	if err != nil {
		t.Fatal(err)
	}
	blocks := ParsePolicyHCL(string(raw))
	for _, tc := range hintCases() {
		t.Run(tc.name, func(t *testing.T) {
			for _, b := range blocks {
				if policyGlobMatches(b.Path, tc.grantPath) && containsAll(b.Capabilities, tc.grantCaps) {
					return
				}
			}
			t.Fatalf("healthscan-policy.hcl has no stanza granting %v on %q", tc.grantCaps, tc.grantPath)
		})
	}
}

// TestShippedPolicyListPathsHaveTrailingSlash: Vault matches a LIST against the policy with the
// trailing slash, so a list-only stanza through "+" without it never applies (#6105).
func TestShippedPolicyListPathsHaveTrailingSlash(t *testing.T) {
	raw, err := os.ReadFile("../../healthscan-policy.hcl")
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range ParsePolicyHCL(string(raw)) {
		if slices.Contains(b.Capabilities, "list") && strings.Contains(b.Path, "+") &&
			!strings.HasSuffix(b.Path, "/") && !strings.HasSuffix(b.Path, "*") && strings.HasSuffix(b.Path, "/role") {
			t.Errorf("list stanza %q lacks the trailing slash", b.Path)
		}
	}
}

func containsAll(have, want []string) bool {
	for _, w := range want {
		if !slices.Contains(have, w) {
			return false
		}
	}
	return true
}

// policyGlobMatches reports whether the Vault ACL pattern ("+" is one segment, a trailing "*" a
// prefix) matches path. A trailing slash is a real, empty last segment: "auth/+/role" does NOT
// match "auth/approle/role/", which is the #6105 failure.
func policyGlobMatches(pattern, path string) bool {
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(path, prefix)
	}
	ps, qs := strings.Split(pattern, "/"), strings.Split(path, "/")
	if len(ps) != len(qs) {
		return false
	}
	for i := range ps {
		if ps[i] != "+" && ps[i] != qs[i] {
			return false
		}
	}
	return true
}
