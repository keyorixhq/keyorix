package accessplan

import (
	"slices"

	"github.com/keyorixhq/keyorix/migrate/internal/vaultdiff"
)

// knownShadowWidening is the QUARANTINE for the one WIDENS class the differential found in
// BuildPolicyItems (CANDIDATE, TODO-ISSUE; docs/fuzzing/vault-diff.md "Findings"): Vault selects
// ONE stanza per path, so a more specific stanza that lacks a capability (and is not a deny)
// removes that capability from the broader glob's paths, but only deny stanzas feed the
// deny-overlap check; a role holding "team-a/*" read plus "team-a/prod/db" create-only still
// gets a project-wide secrets.read.
//
// A widening cell is explained only when Local's selected rule for the probe is not a deny,
// lacks the capability the permission needs, and a shadowed rule on the same path has it. Any
// other WIDENS cell (a deny the planner missed included) stays unexplained and fails.
func explainedWidening(ps []vaultdiff.Policy, r diffResult) (string, bool) {
	if len(r.WidenCells) == 0 {
		return "", false
	}
	for _, c := range r.WidenCells {
		sel, shadowed := vaultdiff.Matching(ps, c.Path)
		if sel == nil || slices.Contains(sel.Caps, "deny") {
			return "", false
		}
		need := neededCaps(c.Perm)
		if slices.ContainsFunc(sel.Caps, func(x string) bool { return slices.Contains(need, x) }) {
			return "", false
		}
		if !slices.ContainsFunc(shadowed, func(m vaultdiff.Match) bool {
			return !slices.Contains(m.Caps, "deny") && slices.ContainsFunc(m.Caps, func(x string) bool { return slices.Contains(need, x) })
		}) {
			return "", false
		}
	}
	return "shadowed by a more specific non-deny stanza", true
}

func neededCaps(perm string) []string {
	switch perm {
	case "secrets.read":
		return []string{"read"}
	case "secrets.write":
		return []string{"create", "update"}
	default:
		return []string{"delete"}
	}
}
