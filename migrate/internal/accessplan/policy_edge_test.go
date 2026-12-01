package accessplan

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/migrate/internal/healthscan"
)

// Policy-language edge cases a real Vault accepts, each pinned against ADR-114's governing rule:
// a migrated grant must be NARROWER than what Vault itself gives the principal, never wider.
// The policy text goes through healthscan.ParsePolicyHCL, as plan-access reads it, before the
// planner sees it: several of these cases were wider than Vault because of what the parser
// dropped, not because of the planner.
//
// Each case lists the policies attached to ONE AppRole role (in order) and the exact role lines
// the planner proposes: a Create names the permissions and the scope it grants, an Unmappable
// the category it is refused under. "Narrower" is checked against the Vault semantics in each
// case's comment, not against what the code happens to do.

type edgePolicy struct{ name, hcl string }

type edgeCase struct {
	name     string
	policies []edgePolicy
	want     []string
}

func edgeMapper(t *testing.T) *PathMapper {
	t.Helper()
	m, err := NewPathMapper(
		[]ProjectRef{{ID: 1, Name: "team-a"}, {ID: 2, Name: "team-b"}},
		map[int][]EnvironmentRef{1: {{ID: 10, Name: "prod"}, {ID: 11, Name: "dev"}}, 2: {{ID: 20, Name: "prod"}}},
		[]KVMountInfo{{Path: "secret/", KVVersion: 2}},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// edgeLines plans one role holding the given policies (all attached, in order) and renders the
// KindRole items: "create [perms] project/env path" or "unmappable category path".
func edgeLines(t *testing.T, policies []edgePolicy) []string {
	t.Helper()
	var all []healthscan.Policy
	var names []string
	for _, p := range policies {
		all = append(all, healthscan.Policy{Name: p.name, HCL: p.hcl, Blocks: healthscan.ParsePolicyHCL(p.hcl)})
		names = append(names, p.name)
	}
	items := BuildAppRoleItems([]healthscan.AppRoleRoleConfig{{Mount: "auth/approle", Name: "r", TokenPolicies: names}}, all, edgeMapper(t))
	var out []string
	for _, it := range items {
		if it.Kind != KindRole {
			continue
		}
		_, path, _ := strings.Cut(it.SourceRef, " path:")
		if it.Outcome == Create {
			out = append(out, fmt.Sprintf("create %v %d/%d %s", it.ProposedPermissions, it.ProposedProjectID, it.ProposedEnvironmentID, path))
			continue
		}
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s %s %s", it.Outcome, it.Category, path)))
	}
	slices.Sort(out)
	return out
}

func runEdgeCases(t *testing.T, cases []edgeCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := edgeLines(t, tc.policies)
			want := slices.Clone(tc.want)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Fatalf("got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
			}
		})
	}
}

const (
	allowProdRead = `path "secret/data/team-a/prod/*" { capabilities = ["read"] }`
	createProd    = "create [secrets.read] 1/10 secret/data/team-a/prod/*"
	denyOverlap   = "unmappable deny-overlap secret/data/team-a/prod/*"
)

// `+` matches exactly one path segment, `*` is a prefix glob only at the end. A deny written with
// either must be recognised as bearing on an allow it can overlap: a deny the planner does not
// see is a deny Vault applies and Keyorix does not.
func TestPolicyEdge_GlobsAndSegmentWildcards(t *testing.T) {
	deny := func(path string) []edgePolicy {
		return []edgePolicy{{"p", allowProdRead}, {"d", `path "` + path + `" { capabilities = ["deny"] }`}}
	}
	runEdgeCases(t, []edgeCase{
		// `+` in an allow path: which project/environment it names is open, so it never maps.
		{"plus-in-allow-never-maps", []edgePolicy{{"p", `path "secret/data/+/prod/*" { capabilities = ["read"] }`}},
			[]string{"unmappable unresolved-path-scope secret/data/+/prod/*"}},
		{"plus-in-allow-last-segment", []edgePolicy{{"p", `path "secret/data/team-a/+" { capabilities = ["read"] }`}},
			[]string{"unmappable unresolved-path-scope secret/data/team-a/+"}},
		// A prefix glob that stops mid-segment also matches siblings ("prod-eu"): no scope is named.
		{"trailing-star-without-slash", []edgePolicy{{"p", `path "secret/data/team-a/prod*" { capabilities = ["read"] }`}},
			[]string{"unmappable unresolved-path-scope secret/data/team-a/prod*"}},
		// `*` is literal anywhere but the end of a path in Vault: no environment is named "*".
		{"star-in-the-middle-is-literal", []edgePolicy{{"p", `path "secret/data/team-a/*/db" { capabilities = ["read"] }`}},
			[]string{"unmappable unresolved-path-scope secret/data/team-a/*/db"}},

		// Deny paths that Vault applies to part of the allow's subtree.
		{"deny-with-plus-for-the-environment", deny("secret/data/+/prod/*"), []string{denyOverlap}},
		{"deny-with-plus-for-the-project", deny("secret/data/+/prod/db"), []string{denyOverlap}},
		{"deny-with-plus-in-the-middle", deny("secret/data/team-a/+/db"), []string{denyOverlap}},
		{"deny-with-plus-as-last-segment", deny("secret/data/team-a/prod/+"), []string{denyOverlap}},
		{"deny-with-plus-and-a-glob", deny("secret/data/team-a/+/*"), []string{denyOverlap}},
		{"deny-by-prefix-glob-inside-a-segment", deny("secret/data/team-a/pr*"), []string{denyOverlap}},
		{"deny-by-exact-path-under-the-glob", deny("secret/data/team-a/prod/db"), []string{denyOverlap}},
		{"deny-by-wider-glob", deny("secret/data/team-a/*"), []string{denyOverlap}},
		{"deny-by-mount-wide-glob", deny("secret/*"), []string{denyOverlap}},

		// Denies that cannot reach the allow leave it alone (the check is not simply "any deny").
		{"deny-on-another-project-with-plus", deny("secret/data/team-b/+/db"), []string{createProd}},
		{"deny-on-a-sibling-environment-glob", deny("secret/data/team-a/dev*"), []string{createProd}},
		{"deny-on-another-mount", deny("kv1/team-a/prod/*"), []string{createProd}},
		// "+" is one segment: "team-a/+" names secrets directly under team-a, never under team-a/prod/.
		{"deny-on-one-segment-above-the-environment", deny("secret/data/team-a/+"), []string{createProd}},
	})
}

// "deny" wins over every other capability in the same or any other stanza of any attached policy.
func TestPolicyEdge_DenyWins(t *testing.T) {
	runEdgeCases(t, []edgeCase{
		{"deny-with-read-in-one-stanza", []edgePolicy{{"p", `path "secret/data/team-a/prod/*" { capabilities = ["read", "deny"] }`}},
			nil},
		{"deny-in-a-second-attached-policy", []edgePolicy{{"allow", allowProdRead}, {"deny", `path "secret/data/team-a/prod/db" { capabilities = ["deny"] }`}},
			[]string{denyOverlap}},
		{"deny-listed-before-the-allow", []edgePolicy{{"deny", `path "secret/data/team-a/prod/db" { capabilities = ["deny"] }`}, {"allow", allowProdRead}},
			[]string{denyOverlap}},
		// The legacy `policy = "deny"` shorthand is still accepted by Vault and means the same.
		{"legacy-policy-deny-shorthand", []edgePolicy{{"allow", allowProdRead}, {"deny", `path "secret/data/team-a/prod/db" { policy = "deny" }`}},
			[]string{denyOverlap}},
		// Vault applies the shorthand after the capability list: "deny" replaces it.
		{"legacy-policy-deny-next-to-capabilities", []edgePolicy{{"p", "path \"secret/data/team-a/prod/*\" {\n capabilities = [\"read\"]\n policy = \"deny\"\n}"}},
			nil},
		{"legacy-policy-deny-next-to-capabilities-under-the-allow", []edgePolicy{{"allow", allowProdRead}, {"d", "path \"secret/data/team-a/prod/db\" {\n capabilities = [\"read\"]\n policy = \"deny\"\n}"}},
			[]string{denyOverlap}},
		// A deny next to sudo is still a deny: Vault ignores the stanza's other capabilities.
		{"deny-with-sudo-in-one-stanza", []edgePolicy{{"allow", allowProdRead}, {"d", `path "secret/data/team-a/prod/db" { capabilities = ["sudo", "deny"] }`}},
			[]string{denyOverlap}},
		{"templated-deny-with-sudo", []edgePolicy{{"allow", allowProdRead}, {"d", `path "secret/data/team-a/prod/{{identity.entity.name}}" { capabilities = ["deny", "sudo"] }`}},
			[]string{denyOverlap, "unmappable sentinel-or-templated secret/data/team-a/prod/{{identity.entity.name}}"}},
		// A "capabilities" key inside a nested parameter map is a parameter name, not the
		// stanza's capability list: the stanza's own deny still counts.
		{"deny-after-a-nested-capabilities-key", []edgePolicy{{"allow", allowProdRead}, {"d", `path "secret/data/team-a/prod/db" {
  allowed_parameters = { capabilities = ["read"] }
  capabilities = ["deny"]
}`}}, []string{denyOverlap}},
		// A policy text Vault accepts but this parser cannot read cannot be shown to hold no deny.
		{"json-format-policy-with-a-deny", []edgePolicy{{"allow", allowProdRead}, {"deny", `{"path":{"secret/data/team-a/prod/db":{"capabilities":["deny"]}}}`}},
			[]string{denyOverlap, "unmappable sentinel-or-templated"}},
		// A stanza inside a comment grants nothing in Vault.
		{"stanza-in-a-hash-comment", []edgePolicy{{"p", "# path \"secret/data/team-a/prod/*\" { capabilities = [\"read\"] }\npath \"secret/data/team-a/dev/*\" { capabilities = [\"read\"] }\n"}},
			[]string{"create [secrets.read] 1/11 secret/data/team-a/dev/*"}},
		{"stanza-in-a-slash-comment", []edgePolicy{{"p", "// path \"secret/data/team-a/prod/*\" { capabilities = [\"read\"] }\npath \"secret/data/team-a/dev/*\" { capabilities = [\"read\"] }\n"}},
			[]string{"create [secrets.read] 1/11 secret/data/team-a/dev/*"}},
		{"stanza-in-a-block-comment", []edgePolicy{{"p", "/* path \"secret/data/team-a/prod/*\" { capabilities = [\"read\"] } */\npath \"secret/data/team-a/dev/*\" { capabilities = [\"read\"] }\n"}},
			[]string{"create [secrets.read] 1/11 secret/data/team-a/dev/*"}},
		// A comment after a stanza must not swallow the stanza after it.
		{"trailing-comment-after-a-stanza", []edgePolicy{{"p", "path \"secret/data/team-a/prod/*\" { capabilities = [\"read\"] } # trailing\npath \"secret/data/team-a/dev/*\" { capabilities = [\"read\"] }\n"}},
			[]string{createProd, "create [secrets.read] 1/11 secret/data/team-a/dev/*"}},
	})
}

// The default policy is attached to every token unless the role opts out, and operators edit it.
// Its grants are never migrated (they are token self-service), but a deny in it applies to every
// allow the role holds.
func TestPolicyEdge_DefaultPolicy(t *testing.T) {
	stock := `path "auth/token/lookup-self" { capabilities = ["read"] }
path "cubbyhole/*" { capabilities = ["create", "read", "update", "delete", "list"] }`
	runEdgeCases(t, []edgeCase{
		{"stock-default-adds-nothing", []edgePolicy{{"default", stock}, {"p", allowProdRead}}, []string{createProd}},
		{"default-alone-adds-nothing", []edgePolicy{{"default", stock}}, nil},
		{"default-with-an-org-wide-deny", []edgePolicy{{"default", stock + "\npath \"secret/data/team-a/prod/db\" { capabilities = [\"deny\"] }"}, {"p", allowProdRead}},
			[]string{denyOverlap}},
		{"default-with-a-deny-and-sudo", []edgePolicy{{"default", stock + "\npath \"secret/data/team-a/prod/db\" { capabilities = [\"deny\", \"sudo\"] }"}, {"p", allowProdRead}},
			[]string{denyOverlap}},
		{"default-with-an-unrelated-deny", []edgePolicy{{"default", stock + "\npath \"secret/data/team-b/*\" { capabilities = [\"deny\"] }"}, {"p", allowProdRead}},
			[]string{createProd}},
		// An allow added to default is not migrated: narrower than Vault, not wider.
		{"default-with-an-added-allow", []edgePolicy{{"default", stock + "\npath \"secret/data/team-a/dev/*\" { capabilities = [\"read\"] }"}, {"p", allowProdRead}},
			[]string{createProd}},
	})
}

// sudo bypasses the other restrictions of a path, and root is every capability on every path: no
// grant is proposed for either, whatever else the stanza lists.
func TestPolicyEdge_SudoAndRoot(t *testing.T) {
	runEdgeCases(t, []edgeCase{
		{"sudo-alone", []edgePolicy{{"p", `path "secret/data/team-a/prod/*" { capabilities = ["sudo"] }`}},
			[]string{"unmappable sudo secret/data/team-a/prod/*"}},
		{"sudo-with-read", []edgePolicy{{"p", `path "secret/data/team-a/prod/*" { capabilities = ["read", "sudo"] }`}},
			[]string{"unmappable sudo secret/data/team-a/prod/*"}},
		{"sudo-only-system-path", []edgePolicy{{"p", `path "sys/raw/*" { capabilities = ["sudo", "read", "list"] }`}},
			[]string{"unmappable sudo sys/raw/*"}},
		{"system-path-without-sudo", []edgePolicy{{"p", `path "sys/audit/*" { capabilities = ["create", "update", "delete"] }`}},
			[]string{"unmappable mount-management sys/audit/*"}},
		{"root-everything", []edgePolicy{{"p", `path "*" { capabilities = ["create", "read", "update", "delete", "list", "sudo"] }`}},
			[]string{"unmappable sudo *"}},
		// The built-in root policy has no text: attaching it must not turn into a grant.
		{"root-policy-attached", []edgePolicy{{"root", ""}}, nil},
	})
}

// Identity templating resolves per caller: the target is unknowable here, on either side of a deny.
func TestPolicyEdge_Templated(t *testing.T) {
	runEdgeCases(t, []edgeCase{
		{"templated-allow-by-name", []edgePolicy{{"p", `path "secret/data/team-a/{{identity.entity.name}}/*" { capabilities = ["read"] }`}},
			[]string{"unmappable sentinel-or-templated secret/data/team-a/{{identity.entity.name}}/*"}},
		{"templated-allow-by-id", []edgePolicy{{"p", `path "secret/data/{{identity.entity.id}}/*" { capabilities = ["read"] }`}},
			[]string{"unmappable sentinel-or-templated secret/data/{{identity.entity.id}}/*"}},
		{"templated-allow-by-group", []edgePolicy{{"p", `path "secret/data/{{identity.groups.names.admins.id}}/*" { capabilities = ["read"] }`}},
			[]string{"unmappable sentinel-or-templated secret/data/{{identity.groups.names.admins.id}}/*"}},
		// For some caller the template resolves to "team-a/prod/db" or to "team-a": the deny may
		// land inside the allow, so the allow cannot be migrated as it stands.
		{"templated-deny-under-the-allow", []edgePolicy{{"allow", allowProdRead}, {"deny", `path "secret/data/team-a/prod/{{identity.entity.name}}" { capabilities = ["deny"] }`}},
			[]string{denyOverlap, "unmappable sentinel-or-templated secret/data/team-a/prod/{{identity.entity.name}}"}},
		{"templated-deny-at-the-project", []edgePolicy{{"allow", allowProdRead}, {"deny", `path "secret/data/{{identity.entity.name}}/prod/*" { capabilities = ["deny"] }`}},
			[]string{denyOverlap, "unmappable sentinel-or-templated secret/data/{{identity.entity.name}}/prod/*"}},
		{"templated-deny-elsewhere", []edgePolicy{{"allow", allowProdRead}, {"deny", `path "secret/data/team-b/{{identity.entity.name}}" { capabilities = ["deny"] }`}},
			[]string{createProd, "unmappable sentinel-or-templated secret/data/team-b/{{identity.entity.name}}"}},
	})
}

// allowed/required/denied_parameters and min/max_wrapping_ttl restrict WHICH requests a stanza
// permits. Keyorix has no equivalent: migrating the capability alone grants every request.
func TestPolicyEdge_ParameterConstraints(t *testing.T) {
	path := "secret/data/team-a/prod/*"
	refused := []string{"unmappable sentinel-or-templated " + path}
	runEdgeCases(t, []edgeCase{
		{"allowed-parameters-after-capabilities", []edgePolicy{{"p", `path "` + path + `" {
  capabilities = ["create", "update"]
  allowed_parameters = { "data" = [] }
}`}}, refused},
		{"required-parameters-after-capabilities", []edgePolicy{{"p", `path "` + path + `" {
  capabilities = ["create", "update"]
  required_parameters = ["owner"]
}`}}, refused},
		{"required-parameters-before-capabilities", []edgePolicy{{"p", `path "` + path + `" {
  required_parameters = ["owner"]
  capabilities = ["create", "update"]
}`}}, refused},
		{"denied-parameters-on-a-read", []edgePolicy{{"p", `path "` + path + `" {
  capabilities = ["read"]
  denied_parameters = { "password" = [] }
}`}}, refused},
		{"min-wrapping-ttl-on-a-read", []edgePolicy{{"p", `path "` + path + `" {
  capabilities = ["read"]
  min_wrapping_ttl = "1m"
}`}}, refused},
		{"max-wrapping-ttl-on-a-read", []edgePolicy{{"p", `path "` + path + `" {
  capabilities = ["read"]
  max_wrapping_ttl = "5m"
}`}}, refused},
		// A nested map before "capabilities" no longer ends the stanza early: the capabilities are
		// read, and the parameter constraint refuses the stanza.
		{"allowed-parameters-before-capabilities", []edgePolicy{{"p", `path "` + path + `" {
  allowed_parameters = { "data" = [] }
  capabilities = ["create", "update"]
}`}}, []string{"unmappable sentinel-or-templated " + path}},
		// A constrained stanza next to a plain one: only the constrained one is refused.
		{"constraint-on-one-stanza-only", []edgePolicy{{"p", `path "` + path + `" { capabilities = ["read"] }
path "secret/data/team-a/dev/*" {
  capabilities = ["read"]
  required_parameters = ["owner"]
}`}}, []string{createProd, "unmappable sentinel-or-templated secret/data/team-a/dev/*"}},
	})
}

// list reveals names, patch and the like have no Keyorix capability of their own.
func TestPolicyEdge_Capabilities(t *testing.T) {
	runEdgeCases(t, []edgeCase{
		{"list-without-read", []edgePolicy{{"p", `path "secret/data/team-a/prod/*" { capabilities = ["list"] }`}},
			[]string{"unmappable metadata-only secret/data/team-a/prod/*"}},
		{"list-with-create-is-write-only", []edgePolicy{{"p", `path "secret/data/team-a/prod/*" { capabilities = ["list", "create"] }`}},
			[]string{"create [secrets.write] 1/10 secret/data/team-a/prod/*"}},
		{"patch-alone", []edgePolicy{{"p", `path "secret/data/team-a/prod/*" { capabilities = ["patch"] }`}},
			[]string{"unmappable sentinel-or-templated secret/data/team-a/prod/*"}},
		{"patch-with-read-keeps-only-read", []edgePolicy{{"p", `path "secret/data/team-a/prod/*" { capabilities = ["read", "patch"] }`}},
			[]string{createProd}},
		{"patch-with-update", []edgePolicy{{"p", `path "secret/data/team-a/prod/*" { capabilities = ["patch", "update"] }`}},
			[]string{"create [secrets.write] 1/10 secret/data/team-a/prod/*"}},
		{"no-capabilities", []edgePolicy{{"p", `path "secret/data/team-a/prod/*" { }`}},
			[]string{"unmappable sentinel-or-templated secret/data/team-a/prod/*"}},
		// A capability this tool has never heard of grants nothing here.
		{"unknown-capability", []edgePolicy{{"p", `path "secret/data/team-a/prod/*" { capabilities = ["read", "scan"] }`}},
			[]string{createProd}},
	})
}

// Several policies on one role: Vault takes the union of their allows minus every deny.
func TestPolicyEdge_MultiplePolicies(t *testing.T) {
	runEdgeCases(t, []edgeCase{
		{"two-allows-for-two-environments", []edgePolicy{{"a", allowProdRead}, {"b", `path "secret/data/team-a/dev/*" { capabilities = ["read", "create", "update"] }`}},
			[]string{createProd, "create [secrets.read secrets.write] 1/11 secret/data/team-a/dev/*"}},
		{"same-allow-twice", []edgePolicy{{"a", allowProdRead}, {"b", allowProdRead}},
			[]string{createProd, createProd}},
		{"deny-in-one-allow-in-the-other-environment", []edgePolicy{{"a", allowProdRead}, {"b", `path "secret/data/team-a/dev/*" { capabilities = ["read"] }`}, {"c", `path "secret/data/team-a/dev/db" { capabilities = ["deny"] }`}},
			[]string{createProd, "unmappable deny-overlap secret/data/team-a/dev/*"}},
	})
}

// The planner treats a stanza listing deny as a deny whatever else it lists, independently of the
// parser's own normalisation: stanzas built directly, not parsed, must not slip through as sudo.
func TestBuildPolicyItems_DenyBeforeSudo(t *testing.T) {
	for _, denyPath := range []string{"secret/data/team-a/prod/db", "secret/data/team-a/prod/{{identity.entity.name}}"} {
		policies := []healthscan.Policy{
			{Name: "allow", Blocks: []healthscan.PolicyPathBlock{{Path: "secret/data/team-a/prod/*", Capabilities: []string{"read"}}}},
			{Name: "d", Blocks: []healthscan.PolicyPathBlock{{Path: denyPath, Capabilities: []string{"sudo", "deny"}}}},
		}
		for _, it := range BuildPolicyItems(policies, edgeMapper(t)) {
			if it.Outcome == Create || it.Category == CategorySudo {
				t.Fatalf("deny path %s: got %+v, want the allow refused and no sudo line for the deny", denyPath, it)
			}
		}
	}
}
