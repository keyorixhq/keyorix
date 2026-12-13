package core

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// LIST-VS-GET oracle. The contract it checks is INV-CORE-46 corollary (e)
// (internal/core/INVARIANTS.md):
//
//  1. Safety: a secret in a user's list is one GET allows them to read. The one named
//     exception is a secret the user holds a write ACL on (listed so a writer can find
//     what they may update, though GET refuses to read it). A soft-deleted secret is
//     never listed, write ACL or not: the recycle bin is its only list (#5286).
//  3. Scoped lists (?project_id/?environment_id, #5287): only rows in the scope, each
//     one GET reads, and at least what the unscoped list shows in that scope; the
//     rules above apply to them as to the unscoped list.
//  2. Discoverability: a secret GET allows is in the list for a caller with no role
//     scope (tier 3). For a caller with role scopes (tier 1/2) the documented gap
//     stays: ownership, shares and ACLs outside the scopes are not listed; a secret
//     GET allows through the ROLE itself must be listed.
//
// The decision is made over observations (lvgObs) by lvgViolations, a pure function the
// plant tests below drive with planted defects, so the checker is shown to fire before
// it is trusted over the real world.

type lvgObs struct {
	user     string
	secret   string
	tier3    bool   // the caller has no role-granted read scope
	listed   bool   // in ListReadableSecrets
	gettable bool   // GET reads it: the route gate (AuthorizeSecret) AND GetSecretWithPermissionCheck allow
	source   string // how core GET decides (CheckSecretPermission source), "" for the role
	aclWrite bool   // the user holds a secrets.write ACL on the secret or an ancestor
	// roleAllows: the user's role grants secrets.read at the secret's own scope,
	// whatever else (ownership, a share, an ACL) also allows it. A tier-2 caller must
	// list such a secret; the source of core GET cannot say, it reports the first term
	// that allows (owner before role).
	roleAllows bool
	// coreOnly: core GET allows but the route gate refuses (an owner with no role,
	// share or ACL grant: the gate has no owner term). Not gettable, so not listed.
	coreOnly bool
	// deleted: the secret is soft-deleted. It is listed only by the recycle bin, never
	// by a listing, whatever grant the user still holds on the row (#5286).
	deleted bool
	// listedBeforeDelete: a deleted secret this user listed while it was live, so the
	// grant that would list it is exercised.
	listedBeforeDelete bool
	// surface is the scoped listing observed ("p1", "p1/e1a", ...), "" for the
	// unscoped one. A scoped observation covers only the secrets in its scope.
	surface string
	// inUnscoped: the unscoped list carries the secret. A scoped list shows at least
	// what the unscoped one shows in its scope (#5287).
	inUnscoped bool
}

func lvgViolations(obs []lvgObs) []string {
	var out []string
	for _, o := range obs {
		switch {
		case o.listed && o.deleted:
			out = append(out, fmt.Sprintf("LEAK %s lists %q, a soft-deleted secret (the recycle bin is the only list of those)", o.user, o.secret))
		case o.listed && !o.gettable && !o.aclWrite:
			out = append(out, fmt.Sprintf("LEAK %s lists %q but GET refuses", o.user, o.secret))
		case o.surface != "" && o.inUnscoped && !o.listed:
			out = append(out, fmt.Sprintf("MISS %s: the %s list drops %q that the unscoped list shows", o.user, o.surface, o.secret))
		case o.gettable && !o.listed && o.tier3:
			out = append(out, fmt.Sprintf("MISS %s (no role scope) cannot find %q that GET allows via %q", o.user, o.secret, o.source))
		case o.gettable && !o.listed && !o.tier3 && o.roleAllows:
			out = append(out, fmt.Sprintf("MISS %s (role scope) does not list %q that GET allows via the role", o.user, o.secret))
		}
	}
	sort.Strings(out)
	return out
}

// lvgCovered reports whether obs exercise what the oracle is about: a world that lists
// nothing, or only has role-scoped callers, would pass vacuously.
func lvgCovered(obs []lvgObs) error {
	var listedOK, tier3, tier3Listed, roleGettable, coreOnly, deletedHeld, scopedShare, scopedRole bool
	for _, o := range obs {
		listedOK = listedOK || (o.listed && o.gettable)
		tier3 = tier3 || o.tier3
		tier3Listed = tier3Listed || (o.tier3 && o.listed)
		roleGettable = roleGettable || (!o.tier3 && o.gettable && o.roleAllows)
		coreOnly = coreOnly || o.coreOnly
		deletedHeld = deletedHeld || (o.deleted && o.listedBeforeDelete && o.tier3)
		scopedShare = scopedShare || (o.surface != "" && o.tier3 && o.gettable && strings.HasSuffix(o.source, "_share"))
		scopedRole = scopedRole || (o.surface != "" && !o.tier3 && o.gettable && o.roleAllows)
	}
	switch {
	case len(obs) < 1000:
		return fmt.Errorf("only %d observations", len(obs))
	case !listedOK:
		return fmt.Errorf("no secret is both listed and gettable")
	case !tier3 || !tier3Listed:
		return fmt.Errorf("no tier-3 caller lists anything")
	case !roleGettable:
		return fmt.Errorf("no role-scope caller can GET a secret through the role")
	case !coreOnly:
		return fmt.Errorf("no owner is refused by the gate while core GET allows: the owner term is not exercised")
	case !deletedHeld:
		return fmt.Errorf("no tier-3 caller listed a secret before it was soft-deleted: the deleted case is not exercised")
	case !scopedShare:
		return fmt.Errorf("no tier-3 caller can GET a shared secret inside a scoped listing: the scoped share case is not exercised")
	case !scopedRole:
		return fmt.Errorf("no role-scope caller can GET a secret through the role inside a scoped listing")
	}
	return nil
}

func TestListVsGet_OracleOverShareBatchWorld(t *testing.T) {
	sw := sbBuild(t, "sqlite")
	c, db := sw.w.core, sw.w.db
	ctx := context.Background()
	// The world's owner is users[0], who would list all of it by ownership; give the
	// secrets an owner who is not one of the callers, so ownership does not mask the
	// share, ACL and role decisions under test, then hand every third secret to a
	// caller, so the owner term (ownership grants nothing at the gate) is observed too.
	owner := sw.w.user()
	require.NoError(t, db.Model(&models.SecretNode{}).Where("1 = 1").Update("owner_id", owner.ID).Error)
	for i, s := range sw.targets {
		if s.IsSecret && i%3 == 0 {
			require.NoError(t, db.Model(&models.SecretNode{}).Where("id = ?", s.ID).Update("owner_id", sw.users[i%len(sw.users)].id).Error)
		}
	}
	// One tier-3 caller owns two more live secrets, so the bounded surface below cuts a
	// tier-3 list (#5289).
	for _, u := range sw.users {
		globalOK, aerr := c.AuthorizePrincipal(ctx, actorTypeFromContext(ctx), u.id, permSecretsRead, Scope{})
		require.NoError(t, aerr)
		scopes, serr := c.GetReadableScopes(ctx, u.id, permSecretsRead)
		require.NoError(t, serr)
		if globalOK || len(scopes) > 0 {
			continue
		}
		handed := 0
		for i, s := range sw.targets {
			if handed < 2 && s.IsSecret && !lvgSyntheticParent(s.Name) && i%3 != 0 && i%5 != 0 {
				require.NoError(t, db.Model(&models.SecretNode{}).Where("id = ?", s.ID).Update("owner_id", u.id).Error)
				handed++
			}
		}
		require.Equal(t, 2, handed)
		break
	}
	targetByID := map[uint]*models.SecretNode{}
	for _, s := range sw.targets {
		targetByID[s.ID] = s
	}
	// Soft-delete every fifth secret with its shares, ACLs and owner left in place (a
	// raw soft delete keeps more grants than DeleteSecret does): no listing may carry
	// it. What each user listed while it was live is recorded first, so the case is
	// shown to bite (#5286).
	deleted := map[uint]bool{}
	for i, s := range sw.targets {
		if s.IsSecret && !lvgSyntheticParent(s.Name) && i%5 == 0 {
			deleted[s.ID] = true
		}
	}
	listedLive := map[uint]map[uint]bool{}
	for _, u := range sw.users {
		resp, err := c.ListReadableSecrets(ctx, u.id, u.id, &models.SecretListFilter{Page: 1, PageSize: 5000})
		require.NoError(t, err, u.label)
		listedLive[u.id] = map[uint]bool{}
		for _, s := range resp.Secrets {
			listedLive[u.id][s.ID] = deleted[s.ID]
		}
	}
	for id := range deleted {
		require.NoError(t, db.Delete(&models.SecretNode{}, id).Error)
	}

	// The surfaces: the unscoped list and the scoped project views (#5287). A scoped
	// list carries only rows in its scope, every one GET reads, and at least what the
	// unscoped list shows there.
	type lvgSurface struct {
		name       string
		project    uint
		env        uint
		hasProject bool
	}
	surfaces := []lvgSurface{
		{name: ""},
		{name: "p1", project: sw.p1.ID, hasProject: true},
		{name: "p2", project: sw.p2.ID, hasProject: true},
		{name: "p1/e1a", project: sw.p1.ID, env: sw.e1a.ID, hasProject: true},
	}
	inScope := func(sf lvgSurface, n *models.SecretNode) bool {
		return !sf.hasProject || (n.ProjectID == sf.project && (sf.env == 0 || n.EnvironmentID == sf.env))
	}

	var obs []lvgObs
	fullUnscoped := map[uint]map[uint]bool{}
	tier3Of := map[uint]bool{}
	for _, u := range sw.users {
		globalOK, aerr := c.AuthorizePrincipal(ctx, actorTypeFromContext(ctx), u.id, permSecretsRead, Scope{})
		require.NoError(t, aerr)
		scopes, serr := c.GetReadableScopes(ctx, u.id, permSecretsRead)
		require.NoError(t, serr)
		tier3 := !globalOK && len(scopes) == 0
		tier3Of[u.id] = tier3

		// How GET decides each target for this user, once for every surface.
		base := map[uint]lvgObs{}
		for _, s := range sw.targets {
			if !s.IsSecret || lvgSyntheticParent(s.Name) {
				continue
			}
			_, gerr := c.GetSecretWithPermissionCheck(ctx, s.ID, u.id)
			// HTTP and gRPC GET run the route gate first, then the core read.
			gate, aerr2 := c.AuthorizeSecret(ctx, u.id, s.ID, permSecretsRead)
			if deleted[s.ID] {
				// The gate answers "not found" for a deleted row: a refusal, not a fault.
				require.Error(t, gerr, "GET reads a soft-deleted secret")
				gate, aerr2 = false, nil
			}
			require.NoError(t, aerr2)
			roleOK, rerr := c.AuthorizePrincipal(ctx, actorTypeFromContext(ctx), u.id, permSecretsRead, Scope{ProjectID: s.ProjectID, EnvironmentID: s.EnvironmentID})
			require.NoError(t, rerr)
			o := lvgObs{user: u.label, secret: s.Name, tier3: tier3, gettable: gerr == nil && gate,
				roleAllows: roleOK, coreOnly: gerr == nil && !gate,
				deleted: deleted[s.ID], listedBeforeDelete: listedLive[u.id][s.ID]}
			if o.gettable {
				if pc, perr := c.CheckSecretPermission(ctx, s.ID, u.id, PermissionRead); perr == nil && pc != nil {
					o.source = pc.Source
				}
			}
			o.aclWrite = lvgHoldsWriteACL(t, db, u.id, s.ID)
			base[s.ID] = o
		}

		var unscoped map[uint]bool
		for _, sf := range surfaces {
			f := &models.SecretListFilter{Page: 1, PageSize: 5000}
			if sf.hasProject {
				p := sf.project
				f.ProjectID = &p
			}
			if sf.env != 0 {
				e := sf.env
				f.EnvironmentID = &e
			}
			resp, err := c.ListReadableSecrets(ctx, u.id, u.id, f)
			require.NoError(t, err, "%s %s", u.label, sf.name)
			require.False(t, resp.Truncated, "%s %s", u.label, sf.name)
			listed := map[uint]bool{}
			for _, s := range resp.Secrets {
				listed[s.ID] = true
				// Every listed secret row is checked, not only the targets: a secret the
				// observations do not cover would otherwise escape the safety check. Folders
				// (a role scope lists the tree it grants) are not secrets and are skipped.
				if s.IsSecret && targetByID[s.ID] == nil {
					t.Errorf("LEAK %s lists %d (%q), a secret the world's observations do not cover", u.label, s.ID, s.Name)
				}
				if !inScope(sf, s.SecretNode) {
					t.Errorf("LEAK %s: the %s list carries %q from project %d environment %d", u.label, sf.name, s.Name, s.ProjectID, s.EnvironmentID)
				}
			}
			if sf.name == "" {
				unscoped = listed
				fullUnscoped[u.id] = listed
			}
			for _, s := range sw.targets {
				o, ok := base[s.ID]
				if !ok || !inScope(sf, s) {
					continue
				}
				o.listed, o.surface = listed[s.ID], sf.name
				o.inUnscoped = sf.name != "" && unscoped[s.ID]
				obs = append(obs, o)
			}
		}
	}
	require.NoError(t, lvgCovered(obs))
	if v := lvgViolations(obs); len(v) > 0 {
		show := v
		if len(show) > 15 {
			show = show[:15]
		}
		t.Fatalf("%d list-vs-get violations, first %d:\n%s", len(v), len(show), strings.Join(show, "\n"))
	}

	// The bounded surface (#5289): a list cut at a bound degrades instead of failing. It
	// stays safe (a subset of the full list, whose every row the checks above cleared)
	// and says it is partial whenever a row was cut. The bound is the listing row bound
	// forced to 1, so every caller who owns or can read more than one row is cut. A
	// tier-3 caller's cut list must be seen: that is the owned ∪ shared path #5289
	// changed (tier 1/2 lists were already marked by the per-scope bound).
	c.listingMaxRowsOverride = 1
	defer func() { c.listingMaxRowsOverride = 0 }()
	sawTier3Truncated := false
	for _, u := range sw.users {
		resp, err := c.ListReadableSecrets(ctx, u.id, u.id, &models.SecretListFilter{Page: 1, PageSize: 5000})
		require.NoError(t, err, "%s bounded: a list over a bound degrades, it does not fail", u.label)
		for _, s := range resp.Secrets {
			if !fullUnscoped[u.id][s.ID] {
				t.Errorf("LEAK %s: the bounded list carries %d (%q) that the full list does not", u.label, s.ID, s.Name)
			}
		}
		if len(resp.Secrets) < len(fullUnscoped[u.id]) && !resp.Truncated {
			t.Errorf("MISS %s: the bounded list drops %d of %d rows without saying it is partial", u.label, len(fullUnscoped[u.id])-len(resp.Secrets), len(fullUnscoped[u.id]))
		}
		// Owned rows the gate refuses are dropped after the fetch, so a cut owned fetch
		// need not shorten the list; the flag is what says the fetch was cut.
		sawTier3Truncated = sawTier3Truncated || (tier3Of[u.id] && resp.Truncated)
	}
	require.True(t, sawTier3Truncated, "no tier-3 caller's list was cut: the bounded surface checks nothing")
}

// lvgSyntheticParent: secrets whose ancestor chain the world builds by raw row writes
// (a folder removed with db.Delete, a parent cycle) that no product path can produce:
// DeleteSecret revokes the node's ACLs and shares in the same transaction, which is what
// makes those states differ from anything reachable.
func lvgSyntheticParent(name string) bool {
	return strings.HasPrefix(name, "gone-parent|") || strings.HasPrefix(name, "cyc-")
}

// lvgHoldsWriteACL reads the ACL rows straight from the table, without the production
// walk: the user's ACL on the secret or any ancestor (at most 64 steps, cycle-safe)
// lists secrets.write.
func lvgHoldsWriteACL(t *testing.T, db *gorm.DB, userID, secretID uint) bool {
	t.Helper()
	seen := map[uint]bool{}
	id := secretID
	for step := 0; step < 64 && id != 0 && !seen[id]; step++ {
		seen[id] = true
		var acl models.SecretACL
		if err := db.Where("secret_id = ? AND user_id = ?", id, userID).Limit(1).Find(&acl).Error; err != nil {
			t.Fatalf("read ACL: %v", err)
		}
		if acl.ID != 0 && strings.Contains(acl.Permissions, "secrets.write") {
			return true
		}
		var node models.SecretNode
		if err := db.Unscoped().Select("id", "parent_id").Where("id = ?", id).Limit(1).Find(&node).Error; err != nil {
			t.Fatalf("read node: %v", err)
		}
		if node.ParentID == nil {
			return false
		}
		id = *node.ParentID
	}
	return false
}

// ---- plants: the checker must fire on each of these, and stay quiet on the controls ----

func lvgBase() []lvgObs {
	return []lvgObs{
		{user: "u-tier3", secret: "a", tier3: true, listed: true, gettable: true, source: "direct_share"},
		{user: "u-role", secret: "b", listed: true, gettable: true, source: "rbac", roleAllows: true},
		{user: "u-role", secret: "c", listed: false, gettable: true, source: "acl"}, // documented tier-2 gap
		{user: "u-none", secret: "d", tier3: true},
	}
}

func TestListVsGet_CheckerPlants(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(o []lvgObs) []lvgObs
		want   string // substring of the first violation, "" = must be clean
	}{
		{"control: base is clean", func(o []lvgObs) []lvgObs { return o }, ""},
		{"plant: listed secret GET refuses", func(o []lvgObs) []lvgObs {
			return append(o, lvgObs{user: "u-tier3", secret: "x", tier3: true, listed: true})
		}, "LEAK"},
		{"plant: listed in a role scope, GET refuses", func(o []lvgObs) []lvgObs {
			return append(o, lvgObs{user: "u-role", secret: "x", listed: true})
		}, "LEAK"},
		{"plant: tier-3 caller cannot find a share GET allows", func(o []lvgObs) []lvgObs {
			return append(o, lvgObs{user: "u-tier3", secret: "x", tier3: true, gettable: true, source: "group_share"})
		}, "MISS"},
		{"plant: tier-3 caller cannot find an ACL secret", func(o []lvgObs) []lvgObs {
			return append(o, lvgObs{user: "u-tier3", secret: "x", tier3: true, gettable: true, source: "acl"})
		}, "MISS"},
		{"plant: role-scope caller does not list a role-readable secret", func(o []lvgObs) []lvgObs {
			return append(o, lvgObs{user: "u-role", secret: "x", gettable: true, source: "rbac", roleAllows: true})
		}, "MISS"},
		{"plant: role-scope owner of a role-readable secret does not list it", func(o []lvgObs) []lvgObs {
			// core GET reports "owner" first; the role also allows it, so it must be listed
			return append(o, lvgObs{user: "u-role", secret: "x", gettable: true, source: "owner", roleAllows: true})
		}, "MISS"},
		{"control: tier-2 gap sources are not flagged", func(o []lvgObs) []lvgObs {
			return append(o,
				lvgObs{user: "u-role", secret: "x", gettable: true, source: "owner"},
				lvgObs{user: "u-role", secret: "y", gettable: true, source: "direct_share"},
				lvgObs{user: "u-role", secret: "z", gettable: true, source: "group_share"})
		}, ""},
		{"control: a write ACL is the one listed-but-unreadable case", func(o []lvgObs) []lvgObs {
			return append(o, lvgObs{user: "u-tier3", secret: "x", tier3: true, listed: true, aclWrite: true})
		}, ""},
		{"plant: the write-ACL exception does not cover a miss", func(o []lvgObs) []lvgObs {
			return append(o, lvgObs{user: "u-tier3", secret: "x", tier3: true, gettable: true, source: "acl", aclWrite: true})
		}, "MISS"},
		{"plant: a scoped list drops a secret the unscoped list shows", func(o []lvgObs) []lvgObs {
			return append(o, lvgObs{user: "u-role", secret: "x", surface: "p1", inUnscoped: true, gettable: true, source: "acl"})
		}, "unscoped list shows"},
		{"plant: a tier-3 caller's scoped list misses a share", func(o []lvgObs) []lvgObs {
			return append(o, lvgObs{user: "u-tier3", secret: "x", tier3: true, surface: "p1", gettable: true, source: "group_share"})
		}, "MISS"},
		{"control: a scoped list may show more than the unscoped one (own grants in scope)", func(o []lvgObs) []lvgObs {
			return append(o, lvgObs{user: "u-role", secret: "x", surface: "p2", listed: true, gettable: true, source: "acl"})
		}, ""},
		{"plant: a soft-deleted secret is listed", func(o []lvgObs) []lvgObs {
			return append(o, lvgObs{user: "u-tier3", secret: "x", tier3: true, listed: true, deleted: true})
		}, "soft-deleted"},
		{"plant: a soft-deleted secret is listed even under a write ACL", func(o []lvgObs) []lvgObs {
			return append(o, lvgObs{user: "u-tier3", secret: "x", tier3: true, listed: true, aclWrite: true, deleted: true})
		}, "soft-deleted"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := lvgViolations(tc.mutate(lvgBase()))
			if tc.want == "" {
				require.Empty(t, v)
				return
			}
			require.NotEmpty(t, v, "the checker missed the planted defect")
			require.Contains(t, v[0], tc.want)
		})
	}
}

func TestListVsGet_CoverageGuardRejectsAVacuousWorld(t *testing.T) {
	require.Error(t, lvgCovered(nil))
	require.Error(t, lvgCovered(make([]lvgObs, 2000)), "observations that list nothing")
	var noTier3 []lvgObs
	for range 2000 {
		noTier3 = append(noTier3, lvgObs{listed: true, gettable: true})
	}
	require.Error(t, lvgCovered(noTier3), "no tier-3 caller")
}
