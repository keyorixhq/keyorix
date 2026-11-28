package accessplan

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The equivalence check of the vaultreal run (realshape_vaultreal_test.go), kept untagged so its
// own logic is tested natively: for every secret path, a migrated machine identity's Keyorix
// access must be allowed by what Vault itself reports (sys/capabilities-self) for the token of the
// principal it was migrated from. Keyorix grants cover a whole project/environment, so a grant
// "covers" every probe routed there by the default convention.

type equivGrant struct {
	project, env int // env 0 = every environment of the project.
	perms        []string
}

// equivGrants lists, per machine identity name, the grants the plan's Create items would make.
func equivGrants(items []Item) map[string][]equivGrant {
	perms := map[string][]string{}
	for _, it := range items {
		if it.Kind == KindRole && it.Outcome == Create {
			perms[it.ProposedName] = it.ProposedPermissions
		}
	}
	out := map[string][]equivGrant{}
	for _, it := range items {
		if it.Kind == KindMachineRoleGrant && it.Outcome == Create {
			out[it.ProposedMachineRef] = append(out[it.ProposedMachineRef], equivGrant{project: it.ProposedProjectID, env: it.ProposedEnvironmentID, perms: perms[it.ProposedRoleRef]})
		}
	}
	return out
}

// equivProbe is one secret path and the project/environment the default convention routes it to.
type equivProbe struct {
	path         string
	project, env int
}

// vaultAllows reports whether a sys/capabilities-self answer lets the principal do what Keyorix
// permission perm would. "deny" always wins; "root" is every capability.
func vaultAllows(perm string, caps []string) bool {
	if slices.Contains(caps, "deny") {
		return false
	}
	if slices.Contains(caps, "root") {
		return true
	}
	switch perm {
	case "secrets.read":
		return slices.Contains(caps, "read")
	case "secrets.write":
		return slices.Contains(caps, "create") || slices.Contains(caps, "update")
	case "secrets.delete":
		return slices.Contains(caps, "delete")
	}
	return false
}

// equivViolations returns one line per (probe, permission) that machine's grants give in Keyorix
// and the capabilities oracle denies in Vault, and how many (probe, permission) pairs the grants
// covered at all (a check that covers nothing proves nothing).
func equivViolations(grants []equivGrant, probes []equivProbe, capabilities func(path string) []string) (covered int, violations []string) {
	for _, p := range probes {
		caps := capabilities(p.path)
		for _, g := range grants {
			if g.project != p.project || (g.env != 0 && g.env != p.env) {
				continue
			}
			for _, perm := range g.perms {
				covered++
				if !vaultAllows(perm, caps) {
					violations = append(violations, fmt.Sprintf("%s on %s: Keyorix grants it (scope %d/%d), Vault capabilities %v do not", perm, p.path, g.project, g.env, caps))
				}
			}
		}
	}
	return covered, violations
}

func TestEquivalenceCheck_FlagsAGrantWiderThanVault(t *testing.T) {
	items := []Item{
		{Kind: KindRole, Outcome: Create, ProposedName: "vault-migrated-read", ProposedPermissions: []string{"secrets.read"}},
		{Kind: KindMachineRoleGrant, Outcome: Create, ProposedRoleRef: "vault-migrated-read", ProposedMachineRef: "m", ProposedProjectID: 1, ProposedEnvironmentID: 10},
	}
	grants := equivGrants(items)["m"]
	probes := []equivProbe{
		{"secret/data/team-a/prod/db", 1, 10},
		{"secret/data/team-a/prod/api", 1, 10},
		{"secret/data/team-a/dev/db", 1, 11}, // another environment: not covered by the grant.
		{"secret/data/team-b/prod/db", 2, 20},
	}

	covered, v := equivViolations(grants, probes, func(string) []string { return []string{"read", "list"} })
	if covered != 2 || len(v) != 0 {
		t.Fatalf("Vault allows everything: covered=%d violations=%v, want 2 covered / none", covered, v)
	}
	covered, v = equivViolations(grants, probes, func(path string) []string {
		if path == "secret/data/team-a/prod/db" {
			return []string{"deny"}
		}
		return []string{"read"}
	})
	if covered != 2 || len(v) != 1 || !strings.Contains(v[0], "secret/data/team-a/prod/db") {
		t.Fatalf("Vault denies one covered path: covered=%d violations=%v, want exactly that path flagged", covered, v)
	}
	// A write-only capability set is not read access.
	_, v = equivViolations(grants, probes[:1], func(string) []string { return []string{"create", "update"} })
	if len(v) != 1 {
		t.Fatalf("read granted in Keyorix, only write in Vault: violations=%v, want 1", v)
	}
}

func TestEquivalenceCheck_ProjectWideGrantCoversEveryEnvironment(t *testing.T) {
	grants := []equivGrant{{project: 1, env: 0, perms: []string{"secrets.read"}}}
	probes := []equivProbe{{"secret/data/team-a/prod/db", 1, 10}, {"secret/data/team-a/dev/db", 1, 11}, {"secret/data/team-b/prod/db", 2, 20}}
	covered, v := equivViolations(grants, probes, func(string) []string { return nil })
	if covered != 2 || len(v) != 2 {
		t.Fatalf("covered=%d violations=%v, want both team-a probes covered and flagged", covered, v)
	}
}
