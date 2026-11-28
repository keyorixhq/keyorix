package accessplan

import (
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/migrate/internal/healthscan"
)

// A policy Vault lists but refuses to return (403 on its read) may hold a deny. Planning the role's
// other policies without it migrates allows Vault cuts back: every allow attached with it is
// refused, and the unreadable policy is itself reported.
func TestPolicyEdge_UnreadablePolicyRefusesTheRolesAllows(t *testing.T) {
	allow := healthscan.Policy{Name: "allow", HCL: allowProdRead, Blocks: healthscan.ParsePolicyHCL(allowProdRead)}
	unreadableDeny := healthscan.Policy{Name: "deny-prod", Unreadable: true}
	stockDefault := healthscan.Policy{Name: "default", HCL: `path "auth/token/lookup-self" { capabilities = ["read"] }`,
		Blocks: healthscan.ParsePolicyHCL(`path "auth/token/lookup-self" { capabilities = ["read"] }`)}

	plan := func(attached []string, all ...healthscan.Policy) []string {
		items := BuildAppRoleItems([]healthscan.AppRoleRoleConfig{{Mount: "auth/approle", Name: "r", TokenPolicies: attached}}, all, edgeMapper(t))
		var out []string
		for _, it := range items {
			if it.Kind == KindRole {
				out = append(out, string(it.Outcome)+" "+string(it.Category)+" "+it.SourceRef)
			}
		}
		slices.Sort(out)
		return out
	}

	got := plan([]string{"allow", "deny-prod"}, allow, unreadableDeny)
	want := []string{
		"unmappable deny-overlap policy:allow path:secret/data/team-a/prod/*",
		"unmappable deny-overlap policy:deny-prod",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}

	// Not attached to the role: Vault never applies it to this role, so it changes nothing.
	got = plan([]string{"allow"}, allow, unreadableDeny)
	if len(got) != 1 || !strings.HasPrefix(got[0], "create") {
		t.Fatalf("an unreadable policy this role does not hold must not refuse its allows, got %q", got)
	}

	// An unreadable default policy applies to every role.
	got = plan([]string{"allow"}, allow, healthscan.Policy{Name: "default", Unreadable: true})
	if len(got) != 2 || strings.HasPrefix(got[0], "create") || strings.HasPrefix(got[1], "create") {
		t.Fatalf("an unreadable default policy may hold an org-wide deny: got %q", got)
	}

	// Vault attaches default on its own: a role whose token_policies never name it still holds it.
	orgDeny := `path "secret/data/team-a/prod/db" { capabilities = ["deny"] }`
	got = plan([]string{"allow"}, allow, healthscan.Policy{Name: "default", HCL: orgDeny, Blocks: healthscan.ParsePolicyHCL(orgDeny)})
	if len(got) != 1 || got[0] != "unmappable deny-overlap policy:allow path:secret/data/team-a/prod/*" {
		t.Fatalf("a deny in default applies to a role that does not list it: got %q", got)
	}

	// A readable stock default changes nothing.
	got = plan([]string{"default", "allow"}, allow, stockDefault)
	if len(got) != 1 || !strings.HasPrefix(got[0], "create") {
		t.Fatalf("got %q, want the allow to survive a stock default policy", got)
	}
}
