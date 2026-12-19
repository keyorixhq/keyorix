package core_test

import (
	"context"
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testhelper"
	"github.com/stretchr/testify/require"
)

// Seeded-random differential of IPInCIDRs and AuthorizePrincipal against Go references
// written from docs/formal/smt-decisions/SPEC.md (SMT-DECISION-1). No solver.

// specEntryAdmits is SPEC rules B3-B8 for one entry: netip parses the entry (it
// refuses the B8 shapes and leading zeros, Q5, which the generator never emits).
func specEntryAdmits(entry string, src netip.Addr) bool {
	p, err := netip.ParsePrefix(entry)
	if err != nil {
		return false // B8
	}
	a, k := p.Addr(), p.Bits()
	switch {
	case a.Is4In6() && k == 32: // B5
		p = netip.PrefixFrom(a.Unmap(), 32)
	case a.Is4In6() && k < 96: // B6
		return false
	case a.Is4In6(): // B7
		p = netip.PrefixFrom(a.Unmap(), k-96)
	}
	if p.Addr().Is4() != src.Is4() {
		return false // B4: an IPv6 entry admits no IPv4 client, and the converse
	}
	return p.Masked().Contains(src)
}

// specIPInCIDRs is SPEC rules B1, B2, B9.
func specIPInCIDRs(ip string, entries []string) bool {
	src, err := netip.ParseAddr(ip)
	if err != nil || src.Zone() != "" {
		return false // B1
	}
	src = src.Unmap() // B9
	return slices.ContainsFunc(entries, func(e string) bool { return specEntryAdmits(e, src) })
}

func TestSMTDecisionDifferential_IPInCIDRs(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewSource(20261219)) //nolint:gosec // reproducible test input
	pool := []netip.Addr{netip.MustParseAddr("10.1.2.3"), netip.MustParseAddr("192.168.0.255"),
		netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("255.255.255.255"),
		netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("::"), netip.MustParseAddr("::1"),
		netip.MustParseAddr("::ffff:0:1"), netip.MustParseAddr("::fffe:ffff:ffff"), netip.MustParseAddr("::1:0:0:0")}
	near := func(a netip.Addr) netip.Addr { // flip one random bit
		b := a.As16()
		i := rng.Intn(128)
		if a.Is4() {
			i = 96 + rng.Intn(32)
		}
		b[i/8] ^= 1 << (7 - i%8)
		n := netip.AddrFrom16(b)
		if a.Is4() {
			return n.Unmap()
		}
		return n
	}
	entry := func() string {
		a := pool[rng.Intn(len(pool))]
		if rng.Intn(2) == 0 {
			a = near(a)
		}
		switch rng.Intn(6) {
		case 0: // IPv4-mapped text with any prefix
			b := a.As16()
			return fmt.Sprintf("::ffff:%s/%d", netip.AddrFrom4([4]byte(b[12:16])), rng.Intn(129))
		case 1:
			return fmt.Sprintf("%s/%d", a, rng.Intn(140)) // includes out-of-range lengths
		case 2:
			return []string{"garbage", "", "10.0.0.0/", "1.2.3.4", "::/x"}[rng.Intn(5)]
		}
		bits := 33
		if !a.Is4() {
			bits = 129
		}
		return fmt.Sprintf("%s/%d", a, rng.Intn(bits))
	}
	cases := 0
	for range 20000 {
		entries := make([]string, rng.Intn(4))
		for i := range entries {
			entries[i] = entry()
		}
		src := near(pool[rng.Intn(len(pool))])
		ip := src.String()
		if src.Is4() && rng.Intn(2) == 0 {
			ip = "::ffff:" + ip
		}
		cases++
		if got, want := core.IPInCIDRs(ip, entries), specIPInCIDRs(ip, entries); got != want {
			t.Errorf("IPInCIDRs(%q, %q) = %v, SPEC says %v", ip, entries, got, want)
		}
	}
	t.Logf("%d cases", cases)
}

// specRole, specWorld and specDecide are SPEC section C (C1-C7) written out by hand.
type specRole struct {
	override bool
	perms    []string
}

type specWorld struct {
	roles       map[string]specRole
	userGrants  map[uint][]smtGrant // by user
	groupGrants []smtGrant
	memberships map[uint][]smtGrant // by user
	machine     map[uint][]smtGrant // by machine
}

func specCovers(gp, ge, p, e uint) bool { return (gp == 0 || gp == p) && (ge == 0 || ge == e) } // C1

func specDecide(w *specWorld, actor string, id uint, r *core.PATRestriction, perm string, s core.Scope) bool {
	if r != nil && !r.Allows(perm, s) { // C7; Allows itself is judged by the rules-package tests
		return false
	}
	var held []string
	grants := w.machine[id]
	if actor == "user" {
		grants = w.userGrants[id]
		for _, m := range w.memberships[id] { // C2
			if m.Project != 0 && m.Project != s.ProjectID {
				continue
			}
			for _, g := range w.groupGrants {
				if g.Group == m.Group {
					grants = append(grants, g)
				}
			}
		}
	}
	for _, g := range grants {
		if !g.Expired && specCovers(g.Project, g.Environment, s.ProjectID, s.EnvironmentID) { // C3
			held = append(held, g.Role)
		}
	}
	for _, name := range held { // C4: no roles, no allow
		role := w.roles[name]
		if (role.override && actor == "user") || slices.Contains(role.perms, perm) { // C5, C6
			return true
		}
	}
	return false
}

func TestSMTDecisionDifferential_AuthorizePrincipal(t *testing.T) {
	t.Parallel()
	h := testhelper.NewRBACTestHelper(t)
	defer h.Cleanup()
	require.NoError(t, h.DB.AutoMigrate(&models.MachineIdentity{}, &models.MachineIdentityRole{}))
	sw := &smtWorld{h: h, roles: map[string]uint{"admin": testhelper.RoleProjectAdmin}}
	w := &specWorld{roles: map[string]specRole{"admin": {override: true, perms: []string{"secrets.read", "secrets.write",
		"secrets.delete", "users.read", "roles.read", "roles.assign", "audit.read"}}},
		userGrants: map[uint][]smtGrant{}, memberships: map[uint][]smtGrant{}, machine: map[uint][]smtGrant{}}
	for i, r := range []struct {
		name  string
		perms []string
	}{{"read", []string{"secrets.read"}}, {"rw", []string{"secrets.read", "secrets.write"}},
		{"audit", []string{"audit.read", "users.read"}}} {
		h.CreateProjectRoleWithPermissions(t, "smt-diff-"+r.name, uint(51+i), r.perms...)
		sw.roles[r.name] = uint(51 + i)
		w.roles[r.name] = specRole{perms: r.perms}
	}

	rng := rand.New(rand.NewSource(20261219)) //nolint:gosec // reproducible test input
	roleNames := []string{"read", "rw", "audit", "admin"}
	scope := func() (uint, uint) { return uint(rng.Intn(4)), uint(rng.Intn(4)) } // live projects/envs 1-3, 0 = global
	grant := func() smtGrant {
		p, e := scope()
		return smtGrant{Role: roleNames[rng.Intn(len(roleNames))], Project: p, Environment: e, Expired: rng.Intn(5) == 0}
	}
	type key struct {
		a, b, c, d uint
		s          string
	}
	seen := map[key]bool{}
	fresh := func(k key) bool { ok := !seen[k]; seen[k] = true; return ok }

	const nGroups, nUsers, nMachines = 4, 40, 10
	for g := uint(1); g <= nGroups; g++ {
		h.CreateTestGroup(t, fmt.Sprintf("smt-diff-g%d", g), "SMT differential", smtGroupBase+g)
		for range 1 + rng.Intn(3) {
			gr := grant()
			gr.Group = g
			if fresh(key{g, 0, gr.Project, gr.Environment, "g" + gr.Role}) {
				sw.groupGrant(t, gr)
				w.groupGrants = append(w.groupGrants, gr)
			}
		}
	}
	for u := uint(1); u <= nUsers; u++ {
		id := 2000 + u
		h.CreateTestUser(t, fmt.Sprintf("smt-diff-u%d", u), id)
		for range 1 + rng.Intn(3) {
			gr := grant()
			gr.User = id
			if fresh(key{id, 0, gr.Project, gr.Environment, "u" + gr.Role}) {
				sw.userGrant(t, gr)
				w.userGrants[id] = append(w.userGrants[id], gr)
			}
		}
		for range 1 + rng.Intn(3) {
			m := smtGrant{User: id, Group: uint(1 + rng.Intn(nGroups)), Project: uint(rng.Intn(4))}
			if fresh(key{id, m.Group, m.Project, 0, "m"}) {
				sw.membership(t, m)
				w.memberships[id] = append(w.memberships[id], m)
			}
		}
	}
	for m := uint(1); m <= nMachines; m++ {
		id := 3000 + m
		require.NoError(t, h.DB.Create(&models.MachineIdentity{ID: id, ProjectID: 1, Name: fmt.Sprintf("smt-diff-m%d", m), State: "active"}).Error)
		for range 1 + rng.Intn(2) {
			gr := grant()
			gr.Machine, gr.Expired = id, false
			if fresh(key{id, 0, gr.Project, gr.Environment, "x" + gr.Role}) {
				sw.machineGrant(t, gr)
				w.machine[id] = append(w.machine[id], gr)
			}
		}
	}

	perms := []string{"secrets.read", "secrets.write", "secrets.delete", "audit.read", "users.read", "users.write"}
	entries := []string{"secrets.*", "secrets.read", "*", "audit.read", "users.write"}
	ctxBase := context.Background()
	cases, allowed := 0, 0
	for range 4000 {
		actor, id := "user", 2000+uint(1+rng.Intn(nUsers+2)) // two ids with no grants at all
		if rng.Intn(4) == 0 {
			actor, id = "machine", 3000+uint(1+rng.Intn(nMachines))
		}
		var r *core.PATRestriction
		ctx := ctxBase
		if actor == "user" && rng.Intn(3) == 0 {
			p, e := scope()
			r = &core.PATRestriction{ProjectID: p, EnvironmentID: e}
			for range 1 + rng.Intn(3) {
				r.Permissions = append(r.Permissions, entries[rng.Intn(len(entries))])
			}
			ctx = core.WithPATRestriction(ctx, r)
		}
		p, e := uint(rng.Intn(4)), uint(rng.Intn(4))
		s, perm := core.Scope{ProjectID: p, EnvironmentID: e}, perms[rng.Intn(len(perms))]
		at := core.ActorTypeUser
		if actor == "machine" {
			at = core.ActorTypeMachine
		}
		got, err := h.CoreService.AuthorizePrincipal(ctx, at, id, perm, s)
		require.NoError(t, err)
		want := specDecide(w, actor, id, r, perm, s)
		cases++
		if got {
			allowed++
		}
		if got != want {
			t.Errorf("%s %d restriction %+v %q at %+v = %v, SPEC says %v (grants %+v, memberships %+v)",
				actor, id, r, perm, s, got, want, append(w.userGrants[id], w.machine[id]...), w.memberships[id])
		}
	}
	require.Greater(t, allowed, cases/20, "the random worlds must allow a fair share of requests")
	require.Less(t, allowed, cases*9/10, "the random worlds must deny a fair share of requests")
	t.Logf("%d decisions, %d allowed", cases, allowed)
}
