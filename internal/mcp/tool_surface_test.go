package mcp

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// wantToolSurface is the whole MCP tool surface: every tool tools/list advertises and
// the input parameter names of each (nested property names included). It is the
// evidence for the mcp-server threat model rows MCP-5 (no tool takes a credential) and
// MCP-6 (two read-only tools, no mutating tool).
//
// Changing this literal changes the threat model: a PR that adds a tool (for example a
// lease tool) or a parameter must update rows MCP-5 and MCP-6 in
// docs/security/threat-models/mcp-server.md in the same PR.
var wantToolSurface = map[string][]string{
	"keyorix_get_secret":        {"ref"},
	"keyorix_list_secrets":      {"environment", "project"},
	"keyorix_issue_lease":       {"ref", "ttl_seconds"},
	"keyorix_revoke_lease":      {"lease_id"},
	"keyorix_what_can_i_access": {},
}

// credentialParamWords are substrings that must not appear in any tool parameter
// name: the token is read from the process environment only (MCP-5), never taken
// as a model-controlled argument.
var credentialParamWords = []string{
	"token", "credential", "password", "passwd", "secret", "auth", "bearer",
	"apikey", "api_key", "cookie", "session", "private",
}

const toolSurfaceUpdateHint = "the MCP tool surface changed: update wantToolSurface AND the threat model rows " +
	"MCP-5/MCP-6 in docs/security/threat-models/mcp-server.md in the same PR (a new tool or " +
	"parameter re-opens those threats, it does not inherit v1's read-only safety)"

// schemaPropertyNames returns every property name declared in a JSON schema, at
// any nesting depth, so a credential field cannot hide inside an object parameter.
func schemaPropertyNames(schema map[string]any) []string {
	var names []string
	var walk func(v any)
	walk = func(v any) {
		switch n := v.(type) {
		case map[string]any:
			if props, ok := n["properties"].(map[string]any); ok {
				for name, sub := range props {
					names = append(names, name)
					walk(sub)
				}
			}
			for k, sub := range n {
				if k != "properties" {
					walk(sub)
				}
			}
		case []any:
			for _, sub := range n {
				walk(sub)
			}
		}
	}
	walk(schema)
	sort.Strings(names)
	return names
}

// TestToolSurface_ExactlyTwoReadOnlyTools_NoCredentialParameter lists the tools the
// server advertises over tools/list, compares names and parameter names to
// wantToolSurface, checks that no parameter name looks like a credential, and checks
// that tools/call refuses a tool name that is not on the list.
func TestToolSurface_ExactlyTwoReadOnlyTools_NoCredentialParameter(t *testing.T) {
	s := NewServer(&fakeReader{}, "")
	resps := run(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	require.Len(t, resps, 1)
	require.Nil(t, resps[0].Error)
	tools, ok := resultMap(t, resps[0])["tools"].([]any)
	require.True(t, ok, "tools/list result has no tools array")

	got := map[string][]string{}
	for _, raw := range tools {
		tl, ok := raw.(map[string]any)
		require.True(t, ok)
		name, _ := tl["name"].(string)
		require.NotEmpty(t, name)
		_, dup := got[name]
		require.False(t, dup, "tool %q advertised twice", name)
		schema, ok := tl["inputSchema"].(map[string]any)
		require.True(t, ok, "tool %q has no inputSchema object", name)
		props := schemaPropertyNames(schema)
		if props == nil {
			props = []string{}
		}
		got[name] = props

		for _, p := range props {
			lp := strings.ToLower(p)
			for _, w := range credentialParamWords {
				if strings.Contains(lp, w) {
					t.Errorf("tool %q takes parameter %q, which looks like a credential (%q): "+
						"the token must come from the process environment only. %s", name, p, w, toolSurfaceUpdateHint)
				}
			}
		}
		if req, ok := schema["required"].([]any); ok {
			for _, r := range req {
				require.Contains(t, props, r, "tool %q requires undeclared parameter %v", name, r)
			}
		}
	}

	require.Equal(t, wantToolSurface, got, toolSurfaceUpdateHint)

	// Dispatch matches the list: a name that is not advertised (a plausible write
	// tool here) is refused as an unknown method, not executed.
	for _, name := range []string{"keyorix_set_secret", "keyorix_delete_secret", "keyorix_rotate_secret"} {
		resps := run(t, s, fmt.Sprintf(
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":{"ref":"a/b/c","value":"x"}}}`, name))
		require.Len(t, resps, 1)
		require.NotNil(t, resps[0].Error, "tools/call %q must be refused", name)
		require.Equal(t, codeMethodNotFound, resps[0].Error.Code, "tools/call %q", name)
	}
}
