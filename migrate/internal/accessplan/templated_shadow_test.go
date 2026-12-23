package accessplan

import (
	"testing"

	"github.com/keyorixhq/keyorix/migrate/internal/healthscan"
)

// A templated stanza that grants fewer capabilities can resolve, per caller, to a path more
// specific than the broad allow, and Vault then answers that path from the templated stanza only.
// The plan must not migrate the broad allow unmodified (it would grant more than Vault does).
func TestVaultDiff_TemplatedShadowIsRefused(t *testing.T) {
	for _, tc := range []struct{ name, path string }{
		{"entity-name-exact", "secret/data/{{identity.entity.name}}/prod/db"},
		{"entity-metadata-glob", "secret/data/{{identity.entity.metadata.team}}/*"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policies := []healthscan.Policy{{Name: "p", Blocks: []healthscan.PolicyPathBlock{
				block("secret/data/team-a/*", "read", "update"),
				block(tc.path, "read"),
			}}}
			for _, it := range BuildPolicyItems(policies, testPolicyMapper(t)) {
				if it.Outcome == Create {
					t.Fatalf("a Create item was planned despite a narrower templated stanza %q: %+v", tc.path, it)
				}
			}
		})
	}
}
