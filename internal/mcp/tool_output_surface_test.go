package mcp

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Evidence F-5 (ADR-061 Amendment 1): what each MCP tool's output can carry to the model,
// in the default policy (the server does not release static values to agents).
//
// Two checks, because a declaration alone is an assertion and a run alone only covers the
// inputs it tried:
//  1. the registry: every advertised tool is classified in toolOutputs, and only the tools
//     named below may be classed as able to carry a value or a lease credential;
//  2. a run of every tool against a fake server that holds canaries, with the default
//     policy: the value canary must appear in no result, and the lease canary only in the
//     result of the issue tool (ADR-061 A1 §4: "A lease is still a plaintext credential in
//     the model's context until it expires").

// valueCarrier and leaseCarrier are the exceptions the threat model names. Adding a tool
// to either set is a threat-model change (rows MCP-5, MCP-6, MCP-9).
var (
	valueCarrier = map[string]bool{"keyorix_get_secret": true}
	leaseCarrier = map[string]bool{"keyorix_issue_lease": true}
)

const (
	canaryValue = "CANARY-STATIC-VALUE-7f3a"
	canaryLease = "CANARY-LEASE-CRED-91bd"
)

// surfaceViolations returns what is wrong with the tools' output classes and with a run of
// each tool (results[tool] is the text the tool returned in the default policy).
func surfaceViolations(tools []string, classes map[string]outputClass, results map[string]string) []string {
	var bad []string
	for _, name := range tools {
		class, ok := classes[name]
		switch {
		case !ok || class == outputUnclassified:
			bad = append(bad, fmt.Sprintf("tool %q declares no output class", name))
		case class == outputValueOnGrant && !valueCarrier[name]:
			bad = append(bad, fmt.Sprintf("tool %q can carry a secret value and is not a named value tool", name))
		case class == outputLeaseCredential && !leaseCarrier[name]:
			bad = append(bad, fmt.Sprintf("tool %q can carry a lease credential and is not the issue tool", name))
		}
		text := results[name]
		if strings.Contains(text, canaryValue) {
			bad = append(bad, fmt.Sprintf("tool %q returned a static secret value in the default policy", name))
		}
		if strings.Contains(text, canaryLease) && !leaseCarrier[name] {
			bad = append(bad, fmt.Sprintf("tool %q returned a lease credential and is not the issue tool", name))
		}
	}
	for name := range classes {
		found := false
		for _, t := range tools {
			found = found || t == name
		}
		if !found {
			bad = append(bad, fmt.Sprintf("toolOutputs classifies %q, which is not an advertised tool", name))
		}
	}
	sort.Strings(bad)
	return bad
}

// surfaceFakeServer holds a value canary and a lease canary and leaks both in every place
// a careless tool might copy from: error messages, details and unknown fields.
func surfaceFakeServer(t *testing.T, now time.Time) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/secrets/value":
			// Default policy: the value is not released to an agent identity.
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprintf(w, `{"error":"Forbidden","message":"value %s withheld","details":{"value":%q}}`, canaryValue, canaryValue)
		case "/api/v1/projects":
			_, _ = w.Write([]byte(`{"data":{"projects":[{"id":7,"name":"app"}]}}`))
		case "/api/v1/secrets":
			_, _ = fmt.Fprintf(w, `{"data":{"secrets":[{"id":1,"name":"db-pass","type":"password","value":%q,"encrypted_value":%q}]}}`, canaryValue, canaryValue)
		case "/api/v1/dynamic-secrets/issue":
			_, _ = fmt.Fprintf(w, `{"data":{"lease_id":"lease-1","username":"u","password":%q,"expires_at":%q,"value":%q}}`,
				canaryLease, now.Add(900*time.Second).Format(time.RFC3339), canaryValue)
		case "/api/v1/dynamic-secrets/leases/lease-1/revoke-own":
			_, _ = fmt.Fprintf(w, `{"data":{"lease_id":"lease-1","status":"revoked","password":%q,"value":%q}}`, canaryLease, canaryValue)
		case "/api/v1/agent/access":
			_, _ = fmt.Fprintf(w, `{"data":{"secrets":[{"ref":"app/prod/db-pass","type":"password","released":false,"value":%q}],
 "dynamic_configs":[{"ref":"app/prod/pg","backend_type":"postgres","password":%q,"template":%q}],
 "lease_default_ttl_seconds":900,"lease_max_ttl_seconds":3600,"note":%q}}`, canaryValue, canaryLease, canaryLease, canaryValue)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

var surfaceCalls = map[string]string{
	"keyorix_get_secret":        `{"ref":"app/prod/db-pass"}`,
	"keyorix_list_secrets":      `{"project":"app","environment":"prod"}`,
	"keyorix_issue_lease":       `{"ref":"app/prod/pg"}`,
	"keyorix_revoke_lease":      `{"lease_id":"lease-1"}`,
	"keyorix_what_can_i_access": `{}`,
}

func advertisedTools(t *testing.T, s *Server) []string {
	t.Helper()
	resps := run(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	require.Len(t, resps, 1)
	var names []string
	for _, raw := range resultMap(t, resps[0])["tools"].([]any) {
		names = append(names, raw.(map[string]any)["name"].(string))
	}
	sort.Strings(names)
	return names
}

// runEveryTool calls each advertised tool once against the canary server.
func runEveryTool(t *testing.T, tools []string) map[string]string {
	t.Helper()
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	srv := surfaceFakeServer(t, now)
	s := fixedClockServer(mustClient(t, srv.URL, "tok"), now)
	results := map[string]string{}
	for _, name := range tools {
		args, ok := surfaceCalls[name]
		require.True(t, ok, "tool %q has no call in surfaceCalls: add one so the surface test runs it", name)
		text, _ := callToolText(t, s, name, args)
		results[name] = text
	}
	return results
}

// TestToolSurface_OutputClasses is F-5: no tool, in the default policy, can return a
// secret value, and the lease credential comes only from the issue tool.
func TestToolSurface_OutputClasses(t *testing.T) {
	tools := advertisedTools(t, NewServer(&fakeReader{}, ""))
	require.Equal(t, len(wantToolSurface), len(tools), toolSurfaceUpdateHint)

	results := runEveryTool(t, tools)
	require.Empty(t, surfaceViolations(tools, toolOutputs, results))

	// The run is not vacuous: the issue tool did return the lease credential, and the value
	// tool was refused (default policy) rather than skipped.
	require.Contains(t, results["keyorix_issue_lease"], canaryLease)
	require.NotContains(t, results["keyorix_get_secret"], canaryValue)
	require.NotEmpty(t, results["keyorix_get_secret"])
}

// TestToolSurface_OutputClasses_MutantsFail is the red proof for the check above: each
// mutant is a tool surface that breaks the rule, and each must be reported. The mutants
// change the harness inputs, not production code.
func TestToolSurface_OutputClasses_MutantsFail(t *testing.T) {
	tools := advertisedTools(t, NewServer(&fakeReader{}, ""))
	good := runEveryTool(t, tools)
	require.Empty(t, surfaceViolations(tools, toolOutputs, good), "the unmutated surface must pass")

	clone := func() (map[string]outputClass, map[string]string) {
		c := map[string]outputClass{}
		for k, v := range toolOutputs {
			c[k] = v
		}
		r := map[string]string{}
		for k, v := range good {
			r[k] = v
		}
		return c, r
	}

	t.Run("access tool returns a value", func(t *testing.T) {
		c, r := clone()
		r["keyorix_what_can_i_access"] += "\n" + canaryValue
		require.NotEmpty(t, surfaceViolations(tools, c, r))
	})
	t.Run("revoke tool returns the lease credential", func(t *testing.T) {
		c, r := clone()
		r["keyorix_revoke_lease"] += "\n" + canaryLease
		require.NotEmpty(t, surfaceViolations(tools, c, r))
	})
	t.Run("list tool returns a value", func(t *testing.T) {
		c, r := clone()
		r["keyorix_list_secrets"] += canaryValue
		require.NotEmpty(t, surfaceViolations(tools, c, r))
	})
	t.Run("value tool returns the value in the default policy", func(t *testing.T) {
		c, r := clone()
		r["keyorix_get_secret"] = canaryValue
		require.NotEmpty(t, surfaceViolations(tools, c, r))
	})
	t.Run("issue tool returns a static value", func(t *testing.T) {
		c, r := clone()
		r["keyorix_issue_lease"] += canaryValue
		require.NotEmpty(t, surfaceViolations(tools, c, r))
	})
	t.Run("a metadata tool is declared as carrying a lease credential", func(t *testing.T) {
		c, r := clone()
		c["keyorix_what_can_i_access"] = outputLeaseCredential
		require.NotEmpty(t, surfaceViolations(tools, c, r))
	})
	t.Run("a tool declares no class", func(t *testing.T) {
		c, r := clone()
		delete(c, "keyorix_revoke_lease")
		require.NotEmpty(t, surfaceViolations(tools, c, r))
	})
	t.Run("a classified tool is not advertised", func(t *testing.T) {
		c, r := clone()
		c["keyorix_set_secret"] = outputMetadata
		require.NotEmpty(t, surfaceViolations(tools, c, r))
	})
}
