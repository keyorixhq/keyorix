package accessplan

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/keyorixhq/keyorix/migrate/internal/healthscan"
)

// WidenedGrant is one role grant that keyorix-migrate v0.96.0–v0.96.3's apply-access would
// have created for a migrated machine identity but the current mapping rules refuse: the
// grant is wider than the Vault policy stanza it came from (RD-SMT-SPIKE-1). audit-access
// checks each against live Keyorix and reports the ones that exist.
type WidenedGrant struct {
	MachineName   string
	ProjectID     int
	EnvironmentID int // 0 = project-wide.
	RoleName      string
	Permissions   []string
	// SourceRef names the Vault policy stanza ("policy:<name> path:<path>") and Category/Reason
	// say why the current rules refuse it.
	SourceRef string
	Category  UnmappableCategory
	Reason    string
	// AlsoGrantedByCurrentRules is true when the current rules still grant RoleName to the
	// machine in ProjectID at another environment. The Keyorix API lists a machine's roles
	// without their environment, so audit-access can then not tell the widened grant from the
	// legitimate one: it reports the widened one as unconfirmed.
	AlsoGrantedByCurrentRules bool
}

// AuditWidenedGrants returns, for every machine identity Build would name (AppRole roles and
// Kubernetes service-account pairs), the grants v0.96.x would have created that the current
// rules do not, sorted for a stable report. It never reads Keyorix: the caller confirms which
// of these actually exist.
func AuditWidenedGrants(in BuildInput, mapper *PathMapper, k8sIssuer string) []WidenedGrant {
	byName := policiesByName(in.Policies)
	var out []WidenedGrant
	for _, role := range in.AppRoles {
		out = append(out, widenedFor(sanitizeIdentityName("vault-approle", role.Name), role.TokenPolicies, byName, mapper)...)
	}
	if k8sIssuer != "" {
		for _, role := range in.KubernetesRoles {
			if containsLiteral(role.BoundServiceAccountNames, "*") || containsLiteral(role.BoundServiceAccountNamespaces, "*") {
				continue
			}
			for _, ns := range role.BoundServiceAccountNamespaces {
				for _, name := range role.BoundServiceAccountNames {
					machine := sanitizeIdentityName("vault-k8s", role.Name+"-"+ns+"-"+name)
					out = append(out, widenedFor(machine, role.TokenPolicies, byName, mapper)...)
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.MachineName != b.MachineName {
			return a.MachineName < b.MachineName
		}
		if a.ProjectID != b.ProjectID {
			return a.ProjectID < b.ProjectID
		}
		if a.EnvironmentID != b.EnvironmentID {
			return a.EnvironmentID < b.EnvironmentID
		}
		if a.RoleName != b.RoleName {
			return a.RoleName < b.RoleName
		}
		return a.SourceRef < b.SourceRef
	})
	return out
}

// CategoryListAsRead is set only on a WidenedGrant, never on a plan Item: the stanza still maps
// to a Create today, but v0.96.x also mapped its "list" capability to secrets.read, so the
// legacy grant holds secrets.read (every value in the scope) that the stanza never allowed.
const CategoryListAsRead UnmappableCategory = "list-as-read"

type grantKey struct {
	role    string
	project int
	env     int
}

// widenedFor compares the two rule sets for one machine. Each side attaches and parses the
// role's policies its own way: the current rules through resolveAttachedPolicies (default's
// denies included), v0.96.x through legacyV096Attached, so a grant v0.96.x made because it
// could not see a deny is still reported.
func widenedFor(machine string, tokenPolicies []string, byName map[string]healthscan.Policy, mapper *PathMapper) []WidenedGrant {
	current := BuildPolicyItems(resolveAttachedPolicies(tokenPolicies, byName), mapper)
	granted := map[grantKey]bool{}
	grantedRoleInProject := map[grantKey]bool{}
	bySource := map[string][]Item{}
	for _, it := range current {
		bySource[it.SourceRef] = append(bySource[it.SourceRef], it)
		if it.Outcome == Create {
			granted[grantKey{role: it.ProposedName, project: it.ProposedProjectID, env: it.ProposedEnvironmentID}] = true
			grantedRoleInProject[grantKey{role: it.ProposedName, project: it.ProposedProjectID}] = true
		}
	}
	// Every legacy grant the current rules do not also make (same role, so the same permissions,
	// at the same scope) is wider than what the current rules allow for its stanza: refused
	// today, or mapped today with fewer permissions (CategoryListAsRead). A stanza both rule
	// sets refuse (sudo, templated, deny overlap, unresolvable path) yields no legacy grant.
	var out []WidenedGrant
	seen := map[grantKey]bool{}
	for _, g := range legacyV096Grants(legacyV096Attached(tokenPolicies, byName), mapper) {
		k := grantKey{role: g.role, project: g.project, env: g.env}
		if granted[k] || seen[k] {
			continue
		}
		seen[k] = true
		category, reason := whyWider(g, bySource[g.sourceRef])
		out = append(out, WidenedGrant{
			MachineName: machine, ProjectID: g.project, EnvironmentID: g.env,
			RoleName: g.role, Permissions: g.perms, SourceRef: g.sourceRef,
			Category: category, Reason: reason,
			AlsoGrantedByCurrentRules: grantedRoleInProject[grantKey{role: g.role, project: g.project}],
		})
	}
	return out
}

// whyWider says why a legacy grant is wider than what the current rules make of its stanza:
// the refusal when the stanza is Unmappable today, otherwise the permissions it maps to today.
func whyWider(g legacyGrant, current []Item) (UnmappableCategory, string) {
	for _, it := range current {
		if it.Outcome == Unmappable {
			return it.Category, it.Reason
		}
	}
	for _, it := range current {
		if it.Outcome == Create {
			return CategoryListAsRead, fmt.Sprintf("v0.96.x mapped this stanza's \"list\" to secrets.read, which reads every secret value in the scope; the stanza allows only %s (role %s on project %d / environment %d)",
				strings.Join(it.ProposedPermissions, ","), it.ProposedName, it.ProposedProjectID, it.ProposedEnvironmentID)
		}
	}
	return CategoryListAsRead, fmt.Sprintf("the current rules grant nothing for this stanza, but v0.96.x granted %s", strings.Join(g.perms, ","))
}

type legacyGrant struct {
	role      string
	perms     []string
	project   int
	env       int
	sourceRef string
}

// legacyV096Grants reproduces the Create outcomes of keyorix-migrate v0.96.0–v0.96.3's
// BuildPolicyItems (git tag v0.96.3, migrate/internal/accessplan/policies.go and
// pathmapper.go, healthscan/policyparse.go) for one machine's policies: v0.96.3's parse
// (legacyV096Blocks), the same sudo/templated/deny-overlap filtering with v0.96.3's overlap
// test (legacyV096PathsOverlap), "read" and "list" both mapping to secrets.read, and
// legacyV096Resolve's scope. It never uses the live parser or overlap helpers: those now refuse
// shapes v0.96.x granted, and using them here would hide exactly those grants. It exists
// only so audit-access can name the grants those releases created; nothing builds a plan from
// it. TestLegacyV096_MatchesShippedBehaviour pins it to the v0.96.3 test expectations.
func legacyV096Grants(policies []healthscan.Policy, mapper *PathMapper) []legacyGrant {
	type allow struct {
		ref, path string
		perms     []string
	}
	var allows []allow
	var denyPaths []string
	for _, pol := range policies {
		for _, b := range legacyV096Blocks(pol) {
			switch {
			case containsCapability(b.Capabilities, "sudo"), isTemplatedPath(b.Path):
			case containsCapability(b.Capabilities, "deny"):
				denyPaths = append(denyPaths, b.Path)
			default:
				set := map[string]bool{}
				for _, c := range b.Capabilities {
					if c == "list" {
						set["secrets.read"] = true
					} else if p := capabilityToPermission(c); p != "" {
						set[p] = true
					}
				}
				if len(set) == 0 {
					continue
				}
				perms := make([]string, 0, len(set))
				for p := range set {
					perms = append(perms, p)
				}
				sort.Strings(perms)
				allows = append(allows, allow{ref: stanzaRef(pol.Name, b.Path), path: b.Path, perms: perms})
			}
		}
	}
	var out []legacyGrant
	for _, a := range allows {
		if slices.ContainsFunc(denyPaths, func(d string) bool { return legacyV096PathsOverlap(a.path, d) }) {
			continue
		}
		res, ok := mapper.legacyV096Resolve(a.path)
		if !ok {
			continue
		}
		out = append(out, legacyGrant{role: roleName(a.perms), perms: a.perms, project: res.ProjectID, env: res.EnvironmentID, sourceRef: a.ref})
	}
	return out
}

// legacyV096Attached is v0.96.3's resolveAttachedPolicies: the role's token_policies in order,
// with "default" always left out (its denies included). See legacyV096Grants.
func legacyV096Attached(tokenPolicies []string, byName map[string]healthscan.Policy) []healthscan.Policy {
	var out []healthscan.Policy
	for _, name := range tokenPolicies {
		if name == "default" {
			continue
		}
		if p, ok := byName[name]; ok {
			out = append(out, p)
		}
	}
	return out
}

// legacyV096BlockRE and legacyV096CapsRE are v0.96.3's healthscan.ParsePolicyHCL regexes: the
// body ends at the first "}", comments are not stripped, and only a `capabilities` list counts
// (no `policy = "deny"` shorthand).
var legacyV096BlockRE = regexp.MustCompile(`(?s)path\s+"([^"]+)"\s*\{(.*?)\}`)
var legacyV096CapsRE = regexp.MustCompile(`capabilities\s*=\s*\[([^\]]*)\]`)
var legacyV096CapItemRE = regexp.MustCompile(`"([^"]+)"`)

// legacyV096Blocks parses pol.HCL the way v0.96.3 did. A Policy built without HCL text (tests
// that construct stanzas directly) falls back to its Blocks. See legacyV096Grants.
func legacyV096Blocks(pol healthscan.Policy) []healthscan.PolicyPathBlock {
	if pol.HCL == "" {
		return pol.Blocks
	}
	var blocks []healthscan.PolicyPathBlock
	for _, m := range legacyV096BlockRE.FindAllStringSubmatch(pol.HCL, -1) {
		var caps []string
		if cm := legacyV096CapsRE.FindStringSubmatch(m[2]); cm != nil {
			for _, cim := range legacyV096CapItemRE.FindAllStringSubmatch(cm[1], -1) {
				caps = append(caps, cim[1])
			}
		}
		blocks = append(blocks, healthscan.PolicyPathBlock{Path: m[1], Capabilities: caps})
	}
	return blocks
}

// legacyV096PathsOverlap is v0.96.3's pathsOverlap: literal prefixes only, so a "+" segment
// is compared as the literal character. See legacyV096Grants.
func legacyV096PathsOverlap(a, b string) bool {
	aLit, aWild := wildcardSplit(a)
	bLit, bWild := wildcardSplit(b)
	switch {
	case aWild && bWild:
		return strings.HasPrefix(aLit, bLit) || strings.HasPrefix(bLit, aLit)
	case aWild:
		return strings.HasPrefix(b, aLit)
	case bWild:
		return strings.HasPrefix(a, bLit)
	default:
		return a == b
	}
}

// legacyV096Resolve is v0.96.3's PathMapper.Resolve: the first override whose prefix the path
// starts with wins outright, otherwise the first two literal segments after the KV mount (and
// KV v2's data/ or metadata/) name the project and environment. See legacyV096Grants.
func (m *PathMapper) legacyV096Resolve(rawPolicyPath string) (ScopeResolution, bool) {
	for _, ov := range m.overrides {
		if strings.HasPrefix(rawPolicyPath, ov.prefix) {
			return ScopeResolution{ProjectID: ov.projectID, EnvironmentID: ov.environmentID}, true
		}
	}
	_, rest, ok := m.stripMountAndKVInfix(rawPolicyPath)
	if !ok {
		return ScopeResolution{}, false
	}
	segments := literalSegments(rest)
	if len(segments) == 0 {
		return ScopeResolution{}, false
	}
	project, found := m.projectsByName[segments[0]]
	if !found {
		return ScopeResolution{}, false
	}
	if len(segments) == 1 {
		return ScopeResolution{ProjectID: project.ID}, true
	}
	env, found := m.envsByProjectID[project.ID][segments[1]]
	if !found {
		return ScopeResolution{}, false
	}
	return ScopeResolution{ProjectID: project.ID, EnvironmentID: env.ID}, true
}

// String renders a finding as one human-readable line (scope ids as Keyorix reports them).
func (g WidenedGrant) String() string {
	env := "all environments"
	if g.EnvironmentID != 0 {
		env = fmt.Sprintf("environment %d", g.EnvironmentID)
	}
	return fmt.Sprintf("%s holds %s (%s) on project %d / %s, from %s [%s]", g.MachineName, g.RoleName, strings.Join(g.Permissions, ","), g.ProjectID, env, g.SourceRef, g.Category)
}
