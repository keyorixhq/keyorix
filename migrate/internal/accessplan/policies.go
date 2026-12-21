package accessplan

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/keyorixhq/keyorix/migrate/internal/healthscan"
	"github.com/keyorixhq/keyorix/migrate/internal/plan"
)

// rolePrefix is prepended to every Keyorix role this package proposes, so a migrated role is
// visibly distinguishable from a hand-created one of the same capability set at a glance (and
// never collides with a pre-existing customer role name by accident).
const rolePrefix = "vault-migrated"

// capabilityToPermission maps one Vault ACL capability to its Keyorix permission equivalent
// (ADR-114's permission-mapping table). "" means no Keyorix equivalent exists for that
// capability alone (every such capability either already got its own special handling — sudo,
// deny — before reaching here, or is simply not one of the four this tool recognizes).
// "list" maps to nothing: it reveals key names only, and secrets.read would add the values.
func capabilityToPermission(capability string) string {
	switch capability {
	case "read":
		return "secrets.read"
	case "create", "update":
		return "secrets.write"
	case "delete":
		return "secrets.delete"
	default:
		return ""
	}
}

// mappedPermissions converts a stanza's capability list into its deduplicated, sorted Keyorix
// permission set. A capability with no mapping is simply dropped (not every Vault capability —
// e.g. "patch" has no Keyorix write-granularity equivalent beyond secrets.write) — this is a
// narrowing, not a widening: an unmapped capability can never grant something Keyorix couldn't
// otherwise represent.
func mappedPermissions(capabilities []string) []string {
	set := map[string]bool{}
	for _, c := range capabilities {
		if p := capabilityToPermission(c); p != "" {
			set[p] = true
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func containsCapability(capabilities []string, want string) bool {
	return slices.Contains(capabilities, want)
}

// isTemplatedPath reports whether a policy path uses Vault's identity-templating syntax
// ({{identity.entity.id}}, etc.). ADR-114: a templated path's real target depends on who
// authenticates, so no single static Keyorix grant can represent every future holder of it.
func isTemplatedPath(path string) bool {
	return strings.Contains(path, "{{") || strings.Contains(path, "}}")
}

// roleName derives this package's deterministic Keyorix role name for a given permission set —
// the same set always produces the same name, so a repeat run (or a sibling role with the same
// capabilities) resolves to the SAME proposed role rather than a fresh duplicate.
func roleName(permissions []string) string {
	short := make([]string, len(permissions))
	for i, p := range permissions {
		short[i] = strings.TrimPrefix(p, "secrets.")
	}
	sort.Strings(short)
	return rolePrefix + "-" + strings.Join(short, "-")
}

// wildcardSplit splits a Vault ACL path into its literal prefix and whether it ends in Vault's
// one legitimate glob form (a trailing "*"). literal always excludes the "*" itself.
func wildcardSplit(path string) (literal string, wildcard bool) {
	if before, ok := strings.CutSuffix(path, "*"); ok {
		return before, true
	}
	return path, false
}

// pathsOverlap reports whether two Vault ACL paths could ever match the same real secret path —
// the question BuildPolicyItems' deny check needs to decide whether a deny stanza bears on a
// given allow stanza at all. Vault's "+" matches exactly one path segment and a trailing "*"
// matches any suffix (a prefix inside the last segment included). It over-approximates: a segment
// holding a "+" is taken to match any segment of the other path, and a false overlap only
// refuses a grant, where a missed one would migrate an allow Vault's deny cuts back.
func pathsOverlap(a, b string) bool {
	aLit, aWild := wildcardSplit(a)
	bLit, bWild := wildcardSplit(b)
	as, bs := strings.Split(aLit, "/"), strings.Split(bLit, "/")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, y := as[i], bs[i]
		aLast, bLast := aWild && i == len(as)-1, bWild && i == len(bs)-1
		switch {
		case strings.Contains(x, "+") || strings.Contains(y, "+"):
			if aLast || bLast {
				return true
			}
		case aLast && bLast:
			return strings.HasPrefix(x, y) || strings.HasPrefix(y, x)
		case aLast:
			return strings.HasPrefix(y, x)
		case bLast:
			return strings.HasPrefix(x, y)
		case x != y:
			return false
		}
	}
	return len(as) == len(bs)
}

// namedStanza pairs a policy's name with one of its path blocks, for building a SourceRef a
// human reviewer can trace back to the exact Vault policy.
type namedStanza struct {
	policyName string
	block      healthscan.PolicyPathBlock
	perms      []string
}

func stanzaRef(policyName, path string) string {
	return fmt.Sprintf("policy:%s path:%s", policyName, path)
}

// BuildPolicyItems classifies every path/capability stanza across policies — the complete,
// already-resolved attached-policy set for ONE auth-method role or user — into Role Items.
// Every Item's Outcome is Create (never Skip/Conflict — Reconcile resolves those against live
// Keyorix state) except Unmappable ones, which are final.
//
// Scoping note (load-bearing, not incidental): callers must pass exactly one role/user's own
// attached policies, never the Vault-wide policy list. The deny/allow overlap check below is
// only correct within the scope Vault itself would actually apply a deny — two DIFFERENT roles
// each holding one half of an allow/deny pair never interact in Vault, and must not interact
// here either.
func BuildPolicyItems(policies []healthscan.Policy, mapper *PathMapper) []Item {
	var items []Item
	var allows []namedStanza
	var denyPaths []string
	var granting []healthscan.PolicyPathBlock // every non-deny stanza, for impliedAccess.
	var unevaluable []string                  // attached policies whose denies cannot be listed.

	for _, pol := range policies {
		if reason := unevaluableReason(pol); reason != "" {
			unevaluable = append(unevaluable, pol.Name)
			category := CategorySentinelOrTemplated
			if pol.Unreadable {
				category = CategoryDenyOverlap
			}
			items = append(items, Item{Kind: KindRole, Outcome: Unmappable, SourceRef: "policy:" + pol.Name, Category: category, Reason: reason, SourcePolicy: pol.Name})
			continue
		}
		for _, b := range pol.Blocks {
			ref := stanzaRef(pol.Name, b.Path)
			if !containsCapability(b.Capabilities, "deny") {
				granting = append(granting, b)
			}
			switch {
			case containsCapability(b.Capabilities, "deny"):
				// Checked first: Vault ignores every other capability (sudo included) of a stanza
				// that lists deny, so it is a deny whatever else it holds.
				if !isTemplatedPath(b.Path) {
					denyPaths = append(denyPaths, b.Path)
					continue
				}
				// The template resolves per caller, so the deny may land anywhere under the
				// literal prefix before it: treat it as a glob from there.
				denyPaths = append(denyPaths, b.Path[:strings.IndexAny(b.Path, "{}")]+"*")
				items = append(items, templatedItem(ref))
			case containsCapability(b.Capabilities, "sudo"):
				items = append(items, Item{Kind: KindRole, Outcome: Unmappable, SourceRef: ref,
					Category: CategorySudo,
					Reason:   `grants "sudo", a full bypass of every other restriction on this path — no Keyorix equivalent is ever granted by migration`,
				})
			case isTemplatedPath(b.Path):
				items = append(items, templatedItem(ref))
			case b.Constrained:
				items = append(items, Item{Kind: KindRole, Outcome: Unmappable, SourceRef: ref,
					Category: CategorySentinelOrTemplated,
					Reason:   "the stanza restricts which requests it permits (allowed/denied/required_parameters or a wrapping TTL) — Keyorix has no equivalent, and the capabilities alone would permit every request",
				})
			default:
				perms := mappedPermissions(b.Capabilities)
				if len(perms) == 0 && containsCapability(b.Capabilities, "list") {
					items = append(items, Item{Kind: KindRole, Outcome: Unmappable, SourceRef: ref,
						Category: CategoryMetadataOnly,
						Reason:   fmt.Sprintf("capabilities %v list key names but never read values — Keyorix has no list-only permission, and secrets.read would expose every value in the scope", b.Capabilities),
					})
					continue
				}
				if len(perms) == 0 {
					items = append(items, Item{Kind: KindRole, Outcome: Unmappable, SourceRef: ref,
						Category: CategorySentinelOrTemplated,
						Reason:   fmt.Sprintf("capabilities %v have no Keyorix equivalent", b.Capabilities),
					})
					continue
				}
				allows = append(allows, namedStanza{policyName: pol.Name, block: b, perms: perms})
			}
		}
	}

	for _, as := range allows {
		ref := stanzaRef(as.policyName, as.block.Path)
		if len(unevaluable) > 0 {
			items = append(items, Item{Kind: KindRole, Outcome: Unmappable, SourceRef: ref,
				Category: CategoryDenyOverlap, SourcePolicy: as.policyName,
				Reason: fmt.Sprintf("attached policies %v could not be read or parsed, so a deny stanza in them cannot be ruled out — migrating this allow could grant MORE than Vault's actual effective access", unevaluable),
			})
			continue
		}
		if overlapsAnyDeny(as.block.Path, denyPaths) {
			items = append(items, Item{Kind: KindRole, Outcome: Unmappable, SourceRef: ref,
				Category: CategoryDenyOverlap,
				Reason:   "a deny stanza on an overlapping path is attached to the same role/user — migrating this allow unmodified could grant MORE than Vault's actual effective access; review and migrate a narrower scope manually",
			})
			continue
		}
		res, category, reason, ok := mapper.Resolve(as.block.Path)
		if !ok {
			items = append(items, Item{Kind: KindRole, Outcome: Unmappable, SourceRef: ref, Category: category, Reason: reason,
				SourcePolicy: as.policyName, CrossMountEvidence: res.CrossMountEvidence})
			continue
		}
		if narrowedByMoreSpecific(as, granting) {
			items = append(items, Item{Kind: KindRole, Outcome: Unmappable, SourceRef: ref,
				Category: CategoryDenyOverlap, SourcePolicy: as.policyName,
				Reason: "a more specific stanza on an overlapping path grants fewer capabilities — Vault answers that path from the more specific stanza only, so migrating this allow unmodified could grant MORE than Vault's actual effective access; review and migrate a narrower scope manually",
			})
			continue
		}
		name := roleName(as.perms)
		var implied []string
		if slices.Contains(as.perms, "secrets.read") {
			implied = impliedAccess(as.block.Path, mapper, granting, denyPaths)
		}
		items = append(items, Item{
			Kind: KindRole, Outcome: Create, SourceRef: ref,
			ProposedName:          name,
			ProposedProjectID:     res.ProjectID,
			ProposedEnvironmentID: res.EnvironmentID,
			ProposedPermissions:   as.perms,
			ProvenanceKey:         plan.SourceID("role", name, fmt.Sprint(res.ProjectID), fmt.Sprint(res.EnvironmentID)),
			SourcePolicy:          as.policyName,
			ImpliedAccess:         implied,
			CrossMountEvidence:    res.CrossMountEvidence,
		})
	}
	return items
}

// unevaluableReason says why pol's stanzas cannot be trusted to list every deny it holds ("" when
// they can): the policy text could not be read (403), or it is JSON-format, which Vault accepts
// and ParsePolicyHCL does not parse (a JSON policy yields no blocks, so a deny in it is invisible).
func unevaluableReason(pol healthscan.Policy) string {
	switch {
	case pol.Unreadable:
		return fmt.Sprintf("policy %q is attached but could not be read (permission denied): it may hold a deny stanza, so no allow attached with it can be migrated — grant this token read on sys/policies/acl/%s", pol.Name, pol.Name)
	case len(pol.Blocks) == 0 && strings.HasPrefix(strings.TrimSpace(pol.HCL), "{"):
		return fmt.Sprintf("policy %q is JSON-format, which this tool does not parse: it may hold a deny stanza, so no allow attached with it can be migrated — rewrite it in HCL or grant manually", pol.Name)
	}
	return ""
}

func templatedItem(ref string) Item {
	return Item{Kind: KindRole, Outcome: Unmappable, SourceRef: ref,
		Category: CategorySentinelOrTemplated,
		Reason:   "templated path — its real target depends on who authenticates; no static grant can represent it",
	}
}

func overlapsAnyDeny(allowPath string, denyPaths []string) bool {
	for _, d := range denyPaths {
		if pathsOverlap(allowPath, d) {
			return true
		}
	}
	return false
}

// moreSpecificPath reports whether b would be chosen over a by Vault for a path both match: a
// longer literal prefix wins, and at an equal prefix a non-glob wins over a glob. It over-approximates
// (a "+" segment counts as literal text), which can only refuse a grant, never widen one.
func moreSpecificPath(b, a string) bool {
	if a == b {
		return false
	}
	aLit, aWild := wildcardSplit(a)
	bLit, bWild := wildcardSplit(b)
	switch {
	case len(bLit) > len(aLit):
		return true
	case len(bLit) == len(aLit):
		return aWild && !bWild
	}
	return false
}

// narrowedByMoreSpecific reports whether a non-deny stanza that Vault would choose over as for
// some path they both match grants fewer of as's permissions. Vault evaluates a path against ONE
// stanza (the most specific), so such a path does not carry the broader allow's capabilities, and
// only denies were checked before (overlapsAnyDeny). Stanzas on the same path are merged by Vault
// (capabilities union), so they never narrow each other.
func narrowedByMoreSpecific(as namedStanza, granting []healthscan.PolicyPathBlock) bool {
	for _, b := range granting {
		p, templ := b.Path, isTemplatedPath(b.Path)
		if templ {
			// A template resolves per caller to a path of any length, so skip the specificity test
			// and treat the stanza as a glob from its literal prefix (as the deny branch does).
			p = p[:strings.IndexAny(p, "{}")] + "*"
		}
		if (!templ && !moreSpecificPath(p, as.block.Path)) || !pathsOverlap(as.block.Path, p) {
			continue
		}
		have := mappedPermissions(b.Capabilities)
		for _, want := range as.perms {
			if !slices.Contains(have, want) {
				return true
			}
		}
	}
	return false
}
