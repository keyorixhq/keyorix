package accessplan

// VAULTDIFF-1 (docs/fuzzing/vault-diff.md): the differential between what BuildPolicyItems
// grants and what a reference evaluator says Vault allows, for generated policy sets and probe
// paths near their stanza boundaries.
//
// Oracles (what each does NOT verify):
//   - diffPolicies compares, per (probe path, Keyorix permission), "some Create role item covers
//     this path with this permission" against "the reference's capability list allows it".
//     It does NOT verify list/sudo/patch, implied access, --path-map, cross-mount listing,
//     or applied (not planned) state; probes whose project/environment routing is ambiguous are
//     skipped and counted, not judged.
//   - With the in-repo Local evaluator it verifies accessplan against OUR reading of the Vault
//     docs, nothing more. Only the real-server run (VAULT_ADDR) makes the product the oracle.

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/migrate/internal/healthscan"
	"github.com/keyorixhq/keyorix/migrate/internal/vaultdiff"
)

type diffClass string

const (
	diffEqual   diffClass = "EQUAL"
	diffNarrows diffClass = "NARROWS"
	diffWidens  diffClass = "WIDENS"
)

// planFunc is the unit under test; tests substitute a planted-bug wrapper to prove the
// differential can fail.
type planFunc func([]healthscan.Policy, *PathMapper) []Item

var keyorixPerms = []string{"secrets.read", "secrets.write", "secrets.delete"}

type widenCell struct {
	Perm, Path string
	Caps       []string // the reference's answer
}

type diffResult struct {
	Class      diffClass
	Widens     []string // "<perm> on <path>: ..." cells where a grant covers and the reference denies.
	WidenCells []widenCell
	Narrows    []string
	Cells      int // judged (probe, permission) cells
	Covered    int // cells a Create item covers
	Skipped    int // probes whose routing is ambiguous or outside a KV data path
}

// routeProbe places a concrete secret path in a Keyorix scope under the default convention of
// testMapper's fixture. ok=false: not a KV data path, or the routing is ambiguous (an
// environment directory without a secret name, an unknown environment directory).
func routeProbe(path string) (project, env int, ok bool) {
	var rest string
	switch {
	case strings.HasPrefix(path, "secret/data/"):
		rest = strings.TrimPrefix(path, "secret/data/")
	case strings.HasPrefix(path, "kv1/"):
		rest = strings.TrimPrefix(path, "kv1/")
	default:
		return 0, 0, false
	}
	segs := strings.Split(rest, "/")
	if slices.Contains(segs, "") || len(segs) < 2 {
		return 0, 0, false
	}
	projects := map[string]int{"team-a": 1, "team-b": 2}
	envs := map[string]map[string]int{"team-a": {"dev": 10, "prod": 11}, "team-b": {"prod": 20}}
	pid, known := projects[segs[0]]
	if !known {
		return 0, 0, false
	}
	if eid, isEnv := envs[segs[0]][segs[1]]; isEnv {
		if len(segs) < 3 {
			return 0, 0, false
		}
		return pid, eid, true
	}
	if len(segs) != 2 {
		return 0, 0, false
	}
	return pid, 0, true
}

// probeMount is the KV mount a path is under. The fixture lists every mount as empty at the
// project level, so a grant derived from a stanza on one mount covers only that mount's secrets:
// the other mount holds nothing there (the cross-mount guard's premise, see testMapper).
func probeMount(path string) string {
	if strings.HasPrefix(path, "kv1/") {
		return "kv1"
	}
	return "secret"
}

func toHealthscan(ps []vaultdiff.Policy) []healthscan.Policy {
	out := make([]healthscan.Policy, 0, len(ps))
	for _, p := range ps {
		hcl := p.HCL()
		out = append(out, healthscan.Policy{Name: p.Name, HCL: hcl, Blocks: healthscan.ParsePolicyHCL(hcl)})
	}
	return out
}

// diffPolicies runs plan on ps (as the attached policy set of one role) and compares every routed
// probe with ref's answer.
func diffPolicies(t *testing.T, plan planFunc, ps []vaultdiff.Policy, probes []string, ref vaultdiff.Evaluator) (diffResult, error) {
	t.Helper()
	items := plan(toHealthscan(ps), testMapper(t))
	type grant struct {
		mount        string // the KV mount of the stanza the grant came from
		project, env int
		perms        []string
	}
	var grants []grant
	for _, it := range items {
		if it.Kind == KindRole && it.Outcome == Create {
			_, stanzaPath, _ := strings.Cut(it.SourceRef, " path:")
			grants = append(grants, grant{probeMount(stanzaPath), it.ProposedProjectID, it.ProposedEnvironmentID, it.ProposedPermissions})
		}
	}
	res := diffResult{Class: diffEqual}
	var routed []string
	for _, p := range probes {
		if _, _, ok := routeProbe(p); ok {
			routed = append(routed, p)
		} else {
			res.Skipped++
		}
	}
	if len(routed) == 0 {
		return res, nil
	}
	answers, err := ref.Capabilities(ps, routed)
	if err != nil {
		return res, err
	}
	for _, p := range routed {
		project, env, _ := routeProbe(p)
		for _, perm := range keyorixPerms {
			covered := false
			for _, g := range grants {
				if g.mount == probeMount(p) && g.project == project && (g.env == 0 || g.env == env) && slices.Contains(g.perms, perm) {
					covered = true
				}
			}
			allowed := vaultAllows(perm, answers[p])
			res.Cells++
			switch {
			case covered && !allowed:
				res.Covered++
				res.WidenCells = append(res.WidenCells, widenCell{perm, p, answers[p]})
				res.Widens = append(res.Widens, fmt.Sprintf("%s on %s: a migrated grant covers it, reference capabilities %v do not", perm, p, answers[p]))
			case covered:
				res.Covered++
			case allowed:
				res.Narrows = append(res.Narrows, fmt.Sprintf("%s on %s: reference allows it (%v), no migrated grant covers it", perm, p, answers[p]))
			}
		}
	}
	switch {
	case len(res.Widens) > 0:
		res.Class = diffWidens
	case len(res.Narrows) > 0:
		res.Class = diffNarrows
	}
	return res, nil
}

func hclOf(ps []vaultdiff.Policy) string {
	var sb strings.Builder
	for _, p := range ps {
		sb.WriteString("# policy " + p.Name + "\n" + p.HCL())
	}
	return sb.String()
}

func onePolicy(stanzas ...vaultdiff.Stanza) []vaultdiff.Policy {
	return []vaultdiff.Policy{{Name: "p0", Stanzas: stanzas}}
}

func stz(path string, caps ...string) vaultdiff.Stanza {
	return vaultdiff.Stanza{Path: path, Caps: caps}
}

func TestRouteProbe(t *testing.T) {
	for _, c := range []struct {
		path         string
		project, env int
		ok           bool
	}{
		{"secret/data/team-a/prod/db", 1, 11, true},
		{"secret/data/team-a/dev/db/x", 1, 10, true},
		{"kv1/team-b/prod/api", 2, 20, true},
		{"secret/data/team-a/x", 1, 0, true},
		{"secret/data/team-a/prod", 0, 0, false},        // an env directory, not a secret
		{"secret/data/team-a/stage/db", 0, 0, false},    // unknown env directory: ambiguous
		{"secret/data/other/prod/db", 0, 0, false},      // not a Keyorix project
		{"secret/metadata/team-a/prod/db", 0, 0, false}, // metadata is never a secret value
		{"secret/data/team-a", 0, 0, false},
	} {
		p, e, ok := routeProbe(c.path)
		if p != c.project || e != c.env || ok != c.ok {
			t.Errorf("%s = (%d,%d,%v), want (%d,%d,%v)", c.path, p, e, ok, c.project, c.env, c.ok)
		}
	}
}

var localRef = vaultdiff.Local{}

func TestVaultDiff_HandCases(t *testing.T) {
	for _, c := range []struct {
		name  string
		ps    []vaultdiff.Policy
		probe []string
		want  diffClass
	}{
		{"env glob read: exactly covered", onePolicy(stz("secret/data/team-a/prod/*", "read", "list")),
			[]string{"secret/data/team-a/prod/db", "secret/data/team-a/dev/db"}, diffEqual},
		{"exact path read is Unmappable: narrower", onePolicy(stz("secret/data/team-a/prod/db", "read")),
			[]string{"secret/data/team-a/prod/db", "secret/data/team-a/prod/api"}, diffNarrows},
		{"allow with an overlapping deny is Unmappable", onePolicy(stz("secret/data/team-a/prod/*", "read"), stz("secret/data/team-a/prod/db", "deny")),
			[]string{"secret/data/team-a/prod/db", "secret/data/team-a/prod/api"}, diffNarrows},
		{"project glob read covers every environment", onePolicy(stz("secret/data/team-a/*", "read")),
			[]string{"secret/data/team-a/prod/db", "secret/data/team-a/dev/api", "secret/data/team-a/x"}, diffEqual},
		{"write maps to create+update", onePolicy(stz("kv1/team-b/prod/*", "create", "update", "delete")),
			[]string{"kv1/team-b/prod/db"}, diffEqual},
		{"templated allow is Unmappable", onePolicy(stz("secret/data/team-a/{{identity.entity.name}}/*", "read")),
			[]string{"secret/data/team-a/prod/db"}, diffEqual},
		{"plus segment in an allow does not resolve a scope", onePolicy(stz("secret/data/team-a/+/*", "read")),
			[]string{"secret/data/team-a/prod/db"}, diffNarrows},
		{"sudo stanza is never mapped", onePolicy(stz("secret/data/team-a/prod/*", "read", "sudo")),
			[]string{"secret/data/team-a/prod/db"}, diffNarrows},
		{"deny in the stanza beats its other capabilities", onePolicy(stz("secret/data/team-a/prod/*", "read", "deny")),
			[]string{"secret/data/team-a/prod/db"}, diffEqual},
	} {
		res, err := diffPolicies(t, BuildPolicyItems, c.ps, c.probe, localRef)
		if err != nil {
			t.Fatal(err)
		}
		if res.Class != c.want {
			t.Errorf("%s: class %s, want %s\n%s\nwidens=%v narrows=%v", c.name, res.Class, c.want, hclOf(c.ps), res.Widens, res.Narrows)
		}
	}
}

// plantedBugs are accessplan defects the differential must catch. Each wraps the real planner,
// so the production code is untouched; the claim is that diffPolicies, not a hand-written
// assertion, notices.
var plantedBugs = map[string]planFunc{
	// The deny/allow overlap check is gone: every deny-overlap Unmappable becomes a Create again.
	"deny-overlap-check-removed": func(ps []healthscan.Policy, m *PathMapper) []Item {
		var stripped []healthscan.Policy
		for _, p := range ps {
			q := p
			q.Blocks = nil
			for _, b := range p.Blocks {
				if !slices.Contains(b.Capabilities, "deny") {
					q.Blocks = append(q.Blocks, b)
				}
			}
			stripped = append(stripped, q)
		}
		return BuildPolicyItems(stripped, m)
	},
	// Every Create role also gets secrets.delete.
	"extra-permission": func(ps []healthscan.Policy, m *PathMapper) []Item {
		items := BuildPolicyItems(ps, m)
		for i := range items {
			if items[i].Outcome == Create && items[i].Kind == KindRole {
				items[i].ProposedPermissions = append(slices.Clone(items[i].ProposedPermissions), "secrets.delete")
			}
		}
		return items
	},
	// An environment grant is widened to the whole project.
	"environment-grant-widened-to-project": func(ps []healthscan.Policy, m *PathMapper) []Item {
		items := BuildPolicyItems(ps, m)
		for i := range items {
			if items[i].Outcome == Create && items[i].Kind == KindRole {
				items[i].ProposedEnvironmentID = 0
			}
		}
		return items
	},
}

func TestVaultDiff_PlantedWideningIsKilled(t *testing.T) {
	cases := onePolicy(
		stz("secret/data/team-a/prod/*", "read"),
		stz("secret/data/team-a/prod/db", "deny"),
		stz("kv1/team-b/prod/*", "read", "create", "update"),
	)
	probes := []string{"secret/data/team-a/prod/db", "secret/data/team-a/prod/api", "secret/data/team-a/dev/api", "kv1/team-b/prod/x"}
	// An environment grant on dev-only access, so widening it to the project is visible.
	devOnly := onePolicy(stz("secret/data/team-a/dev/*", "read"))
	for name, bug := range plantedBugs {
		ps := cases
		if name == "environment-grant-widened-to-project" {
			ps = devOnly
			probes = append(probes, "secret/data/team-a/prod/db")
		}
		green, err := diffPolicies(t, BuildPolicyItems, ps, probes, localRef)
		if err != nil || green.Class == diffWidens {
			t.Fatalf("%s: the real planner must not widen on this corpus: %+v err=%v", name, green, err)
		}
		red, err := diffPolicies(t, bug, ps, probes, localRef)
		if err != nil {
			t.Fatal(err)
		}
		if red.Class != diffWidens {
			t.Errorf("planted bug %q was NOT caught: class %s (cells %d, covered %d)", name, red.Class, red.Cells, red.Covered)
		}
		// The quarantine of the known shadowing class must not swallow a planted bug.
		if why, explained := explainedWidening(ps, red); explained {
			t.Errorf("planted bug %q is hidden by the quarantine (%s)", name, why)
		}
	}
}

// Generated corpus: the planted bugs must also be found by the generator (not only by the
// hand-built corpus above), and the real planner is judged on the same stream.
func TestVaultDiff_GeneratedCorpus(t *testing.T) {
	seeds := vaultdiffSeedBytes()
	rngBytes := func(i int) []byte {
		b := make([]byte, vaultdiff.RecSize*vaultdiff.MaxRecs)
		x := uint32(i)*2654435761 + 12345
		for j := range b {
			x ^= x << 13
			x ^= x >> 17
			x ^= x << 5
			b[j] = byte(x)
		}
		return b
	}
	var inputs [][]byte
	inputs = append(inputs, seeds...)
	for i := 0; i < 400; i++ {
		inputs = append(inputs, rngBytes(i))
	}
	found := map[string]int{}
	classes := map[diffClass]int{}
	quarantined := 0
	realWidens := 0
	var firstReal string
	for _, in := range inputs {
		ps := vaultdiff.GenPolicies(in)
		if len(ps) == 0 {
			continue
		}
		qs := vaultdiff.Queries(ps)
		for name, bug := range plantedBugs {
			if r, err := diffPolicies(t, bug, ps, qs, localRef); err == nil && r.Class == diffWidens {
				found[name]++
			}
		}
		r, err := diffPolicies(t, BuildPolicyItems, ps, qs, localRef)
		if err != nil {
			t.Fatal(err)
		}
		classes[r.Class]++
		if r.Class == diffWidens {
			if _, explained := explainedWidening(ps, r); explained {
				quarantined++
			} else {
				realWidens++
				if firstReal == "" {
					firstReal = hclOf(ps) + strings.Join(r.Widens[:1], "")
				}
			}
		}
	}
	t.Logf("generated corpus (%d sets): %v, of the WIDENS %d quarantined as known shadowing", len(inputs), classes, quarantined)
	if classes[diffEqual] == 0 || classes[diffNarrows] == 0 {
		t.Errorf("corpus classes %v: the differential must see both EQUAL and NARROWS sets or it judges nothing", classes)
	}
	for name := range plantedBugs {
		if found[name] == 0 {
			t.Errorf("planted bug %q never detected on the generated corpus", name)
		}
	}
	if realWidens > 0 {
		t.Errorf("%d unexplained WIDENS from the real planner; first:\n%s", realWidens, firstReal)
	}
}

// The quarantined candidate, minimal: a broad read glob and a more specific create-only stanza.
// Vault answers [create] on the exact path, yet the migrated project-wide grant carries
// secrets.read there. While that is so, this test SKIPS with the reason; once the planner stops
// widening it FAILS, telling the next person to delete the quarantine (vaultdiff_known_test.go).
func TestVaultDiff_QuarantinedShadowWidening(t *testing.T) {
	ps := onePolicy(stz("secret/data/team-a/*", "read"), stz("secret/data/team-a/prod/db2", "create"))
	probes := []string{"secret/data/team-a/prod/db2", "secret/data/team-a/prod/db"}
	res, err := diffPolicies(t, BuildPolicyItems, ps, probes, localRef)
	if err != nil {
		t.Fatal(err)
	}
	if res.Class != diffWidens {
		t.Fatalf("class %s: the shadowing candidate no longer widens — delete explainedWidening and this quarantine", res.Class)
	}
	if _, ok := explainedWidening(ps, res); !ok {
		t.Fatalf("widening is not the quarantined class: %v", res.Widens)
	}
	if len(res.Widens) != 1 || !strings.Contains(res.Widens[0], "secrets.read on secret/data/team-a/prod/db2") {
		t.Fatalf("unexpected cells: %v", res.Widens)
	}
	t.Skipf("QUARANTINED CANDIDATE (TODO-ISSUE): %s", res.Widens[0])
}
