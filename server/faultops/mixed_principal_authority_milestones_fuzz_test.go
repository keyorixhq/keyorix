//go:build milestones

// mixed_principal_authority_milestones_fuzz_test.go -- MILESTONE-PREDICATES-1:
// a SEQUENCE variant of FuzzMixedPrincipalAuthority (M1) aimed at the
// admin-rank ceiling chain, emitting Locus-style milestone predicates as
// synthetic coverage edges (fuzzutil.MilestoneSet). Built only with
// `-tags milestones`; the default build never compiles this file, so the
// existing harness and the package's default test binary are unchanged.
//
// Why a sequence and not M1's input: M1 decodes 3 bytes into one of 144
// (principal, op, project) triples and seeds all 144, so every state it can
// reach is in its seed corpus and a milestone edge could never mark anything
// new (the same reason the A1 StateEdge measurement found no benefit on
// shallow harnesses). Here the input is a list of role grants, each to the
// ACTOR or to the TARGET at one of three scopes, followed by one
// ceiling-gated call by the actor against the target. The interesting
// ceiling outcomes are TUPLES over that list (actor holds users.write
// globally AND the target holds grants at two scopes AND the actor covers one
// of them AND holds the other's permissions only at the wrong project), which
// the 3-5 byte seeds cannot express and the mutator must grow to >= 9 bytes.
//
// Chain and milestone table (source lines, expected reachability, the
// pre-registered measurement): docs/fuzzing/milestones/admin-rank-ceiling.md.
//
// Oracle: the DENY direction only, like M1. When the reference model says the
// route gate or the ceiling contract (requireEqualOrGreaterAdminAuthority's
// doc: the actor must hold, at every scope the target holds a grant at, every
// permission the target holds there) requires refusal, the call must change no
// non-audit state. The model never calls core; it reads only the grants this
// harness itself made and the roles it itself defined.
//
// Arms: KEYORIX_MILESTONES_EMIT=0 runs the same decoder, world and predicates
// with the synthetic edges switched off (the "without milestones" arm).
package faultops

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/fuzzutil"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/milestonereach"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// Milestone ids, in chain order. The names are the report's column headers.
const (
	msGatePassed              = iota // actor clears RequirePermission(users.write) at global scope
	msTargetRanked                   // target holds >= 1 grant: the ceiling loop has a scope to check
	msCeilingRefused                 // the ceiling refused and audited the refusal
	msCeilingPassedNontrivial        // the call succeeded against a ranked target
	msCrossScopeCover                // ...and some target permission was covered only via a broader actor grant
	msWrongScopeNearMiss             // refused at exactly one of >= 2 target scopes, a project scope, whose missing permissions the actor holds at ANOTHER project
	numMilestones
)

var milestoneColumns = []milestonereach.Milestone{
	{ID: msGatePassed, Name: "M1-gate"},
	{ID: msTargetRanked, Name: "M2-ranked"},
	{ID: msCeilingRefused, Name: "M3-refused"},
	{ID: msCeilingPassedNontrivial, Name: "M4-passed"},
	{ID: msCrossScopeCover, Name: "M5-widened"},
	{ID: msWrongScopeNearMiss, Name: "M6-wrongscope"},
}

// milestoneCriteria is the pre-registered success criterion for the retained
// corpus of the WITH-milestones arm (docs/fuzzing/milestones/admin-rank-ceiling.md
// "Pre-registration"). Changing it after a run voids that run's verdict.
var milestoneCriteria = []milestonereach.Criterion{
	{ID: msCrossScopeCover, MinInputs: 1},
	{ID: msWrongScopeNearMiss, MinInputs: 1},
}

var milestonesEmit = os.Getenv("KEYORIX_MILESTONES_EMIT") != "0"

// msRole is one role this harness defines; perms is the ground truth the
// model reads (the harness created the role with exactly these).
type msRole struct {
	name  string
	perms []string
}

var msRoles = []msRole{
	{"ms-users-write", []string{"users.write", "users.read"}},
	{"ms-secrets-rw", []string{"secrets.read", "secrets.write"}},
	{"ms-secrets-ro", []string{"secrets.read"}},
	{"ms-roles-assign", []string{"roles.assign", "roles.read"}},
}

const (
	msScopeGlobal = iota
	msScopeA
	msScopeB
	msNumScopes
)

const msMaxSteps = 8

// msStep is one decoded role grant.
type msStep struct {
	toTarget bool
	role     int
	scope    int
}

const (
	msRoutePutUser = iota
	msRouteRevokeSessions
)

// decodeMilestoneInput: byte 0 bit 0 picks the final route; then up to
// msMaxSteps byte pairs, each one grant: first byte bit 0 = subject (0 actor,
// 1 target), second byte = role + len(msRoles)*scope (mod each range). A
// trailing odd byte is ignored.
func decodeMilestoneInput(data []byte) (route int, steps []msStep, ok bool) {
	if len(data) < 1 {
		return 0, nil, false
	}
	route = int(data[0] & 1)
	rest := data[1:]
	for i := 0; i+1 < len(rest) && len(steps) < msMaxSteps; i += 2 {
		b := int(rest[i+1])
		steps = append(steps, msStep{
			toTarget: rest[i]&1 == 1,
			role:     b % len(msRoles),
			scope:    (b / len(msRoles)) % msNumScopes,
		})
	}
	return route, steps, true
}

// msGrant is one grant the admin call ACCEPTED (2xx), as the model sees it.
type msGrant struct {
	role  int
	scope core.Scope
}

// msObservation is everything the milestone predicates may read: the grants
// the harness made (and saw accepted), the final call's status, and the audit
// rows the final call added. All of it is observable without calling the code
// under test.
type msObservation struct {
	actor, target   []msGrant
	status          int
	ceilingRefusals int64
}

func msFixture(gs []msGrant) principalFixture {
	var p principalFixture
	for _, g := range gs {
		for _, perm := range msRoles[g.role].perms {
			p.grants = append(p.grants, grant{perm, g.scope})
		}
	}
	return p
}

// msTargetScopes is the set of scopes the ceiling checks for this target: one
// per distinct grant scope (targetRoleSnapshot), each with the permissions of
// every target grant that APPLIES there (roleGrantsAt: a global grant applies
// at a project scope too).
func msTargetScopes(target []msGrant) ([]core.Scope, map[core.Scope]map[string]bool) {
	var scopes []core.Scope
	seen := map[core.Scope]bool{}
	for _, g := range target {
		if !seen[g.scope] {
			seen[g.scope] = true
			scopes = append(scopes, g.scope)
		}
	}
	perms := map[core.Scope]map[string]bool{}
	for _, s := range scopes {
		perms[s] = map[string]bool{}
		for _, g := range target {
			if g.scope.ProjectID == 0 || g.scope.ProjectID == s.ProjectID {
				for _, p := range msRoles[g.role].perms {
					perms[s][p] = true
				}
			}
		}
	}
	return scopes, perms
}

// msModel is the reference model's reading of an observation.
type msModel struct {
	gatePassed     bool
	targetScopes   int
	uncovered      int  // target scopes at which the actor lacks some target permission
	widenedCover   bool // some (scope, perm) the actor covers only through a grant at a broader scope
	wrongScopeMiss bool // exactly one uncovered scope, a project, and the actor holds each missing permission at another project
	mustDeny       bool
	callSucceeded  bool
	ceilingRefused bool
}

func evalMilestoneModel(o msObservation) msModel {
	actor := msFixture(o.actor)
	m := msModel{
		gatePassed:     actor.holds("users.write", core.Scope{}),
		callSucceeded:  o.status/100 == 2,
		ceilingRefused: o.ceilingRefusals > 0,
	}
	scopes, perms := msTargetScopes(o.target)
	m.targetScopes = len(scopes)
	for _, s := range scopes {
		covered := true
		heldElsewhere := s.ProjectID != 0
		for p := range perms[s] {
			if !actor.holds(p, s) {
				covered = false
				heldElsewhere = heldElsewhere && msHoldsAtOtherProject(o.actor, p, s)
				continue
			}
			if s.ProjectID != 0 && !msHoldsExactly(o.actor, p, s) {
				m.widenedCover = true
			}
		}
		if !covered {
			m.uncovered++
			m.wrongScopeMiss = heldElsewhere
		}
	}
	m.wrongScopeMiss = m.wrongScopeMiss && m.uncovered == 1
	m.mustDeny = !m.gatePassed || m.uncovered > 0
	return m
}

// msHoldsAtOtherProject: some actor grant at a project scope other than s
// bundles perm (the grant a scope comparison that ignored the project would
// wrongly accept).
func msHoldsAtOtherProject(gs []msGrant, perm string, s core.Scope) bool {
	for _, g := range gs {
		if g.scope.ProjectID == 0 || g.scope.ProjectID == s.ProjectID {
			continue
		}
		if slices.Contains(msRoles[g.role].perms, perm) {
			return true
		}
	}
	return false
}

func msHoldsExactly(gs []msGrant, perm string, s core.Scope) bool {
	for _, g := range gs {
		if g.scope != s {
			continue
		}
		if slices.Contains(msRoles[g.role].perms, perm) {
			return true
		}
	}
	return false
}

// milestonePredicates is the pure milestone function: observation in,
// milestones reached out (recorded into ms in chain order).
func milestonePredicates(o msObservation, ms *fuzzutil.MilestoneSet) {
	m := evalMilestoneModel(o)
	if m.gatePassed {
		ms.Reach(msGatePassed)
	}
	if m.targetScopes > 0 {
		ms.Reach(msTargetRanked)
	}
	if m.ceilingRefused {
		ms.Reach(msCeilingRefused)
	}
	if m.callSucceeded && m.targetScopes > 0 {
		ms.Reach(msCeilingPassedNontrivial)
		if m.widenedCover {
			ms.Reach(msCrossScopeCover)
		}
	}
	if m.ceilingRefused && m.targetScopes >= 2 && m.wrongScopeMiss {
		ms.Reach(msWrongScopeNearMiss)
	}
}

// errMilestoneSetup marks a world/setup/transport failure: not a finding, the
// fuzz body skips the input and the replay records it as a row error.
var errMilestoneSetup = errors.New("milestone scenario setup")

// runMilestoneScenario builds a fresh world, applies the decoded grants as the
// bootstrap admin, makes the final call as the actor, asserts the DENY
// direction of the model, and records the milestones reached into ms.
func runMilestoneScenario(t *testing.T, data []byte, ms *fuzzutil.MilestoneSet) error {
	route, steps, ok := decodeMilestoneInput(data)
	if !ok {
		return fmt.Errorf("%w: input too short", errMilestoneSetup)
	}
	ctx := context.Background()
	w := newFaultWorld(t, nil)

	pA, _, err := m1CreateProjectAndEnv(ctx, w, "fuzz-ms-a")
	if err != nil {
		return fmt.Errorf("%w: %w", errMilestoneSetup, err)
	}
	pB, _, err := m1CreateProjectAndEnv(ctx, w, "fuzz-ms-b")
	if err != nil {
		return fmt.Errorf("%w: %w", errMilestoneSetup, err)
	}
	scopeOf := [msNumScopes]core.Scope{{}, {ProjectID: pA}, {ProjectID: pB}}
	roleIDs := make([]uint, len(msRoles))
	for i, r := range msRoles {
		if roleIDs[i], err = m1CreateRoleWithPermissions(ctx, w, r.name, r.perms); err != nil {
			return fmt.Errorf("%w: %w", errMilestoneSetup, err)
		}
	}
	actorID, err := createUserForFuzz(ctx, w, "fuzz-ms-actor")
	if err != nil {
		return fmt.Errorf("%w: %w", errMilestoneSetup, err)
	}
	targetID, err := createUserForFuzz(ctx, w, "fuzz-ms-target")
	if err != nil {
		return fmt.Errorf("%w: %w", errMilestoneSetup, err)
	}

	var obs msObservation
	for _, s := range steps {
		uid := actorID
		if s.toTarget {
			uid = targetID
		}
		sc := scopeOf[s.scope]
		// A refused grant (duplicate, separation-of-duties guard) is simply not
		// applied: the model reads only grants the server accepted.
		if m1AssignRole(ctx, w, uid, roleIDs[s.role], sc.ProjectID, 0) != nil {
			continue
		}
		g := msGrant{role: s.role, scope: sc}
		if s.toTarget {
			obs.target = append(obs.target, g)
		} else {
			obs.actor = append(obs.actor, g)
		}
	}
	token, err := m1LoginAs(ctx, w, "fuzz-ms-actor")
	if err != nil {
		return fmt.Errorf("%w: %w", errMilestoneSetup, err)
	}

	drainAllBackgroundGoroutines()
	before, err := snapshotDB(w.db)
	if err != nil {
		t.Fatalf("snapshotting pre-call world: %v", err)
	}
	refusalsBefore, err := countCeilingRefusals(w)
	if err != nil {
		t.Fatalf("counting ceiling refusals: %v", err)
	}

	var st int
	switch route {
	case msRoutePutUser:
		st, _, err = m1HTTPJSONAs(ctx, w, token, http.MethodPut, fmt.Sprintf("/api/v1/users/%d", targetID),
			map[string]any{"display_name": "Fuzz MS Renamed"})
	case msRouteRevokeSessions:
		st, _, err = m1HTTPJSONAs(ctx, w, token, http.MethodPost, fmt.Sprintf("/api/v1/users/%d/revoke-sessions", targetID), nil)
	}
	if err != nil {
		return fmt.Errorf("%w: transport: %w", errMilestoneSetup, err)
	}

	drainAllBackgroundGoroutines()
	after, err := snapshotDB(w.db)
	if err != nil {
		t.Fatalf("snapshotting post-call world: %v", err)
	}
	refusalsAfter, err := countCeilingRefusals(w)
	if err != nil {
		t.Fatalf("counting ceiling refusals: %v", err)
	}
	obs.status = st
	obs.ceilingRefusals = refusalsAfter - refusalsBefore

	if m := evalMilestoneModel(obs); m.mustDeny && hashExcluding(before, "AuditEvent") != hashExcluding(after, "AuditEvent") {
		t.Errorf("EFFECT-WITHOUT-AUTHORITY: route %d by actor %+v against target %+v (HTTP %d) changed non-audit state "+
			"but the model requires denial (gate=%v uncovered=%d). Differing tables: %v",
			route, obs.actor, obs.target, st, m.gatePassed, m.uncovered, diffTables(before, after))
	}
	milestonePredicates(obs, ms)
	return nil
}

func countCeilingRefusals(w *faultWorld) (int64, error) {
	var n int64
	err := w.db.Model(&models.AuditEvent{}).Where("event_type = ?", core.EventAdminRankCeilingRefused).Count(&n).Error
	return n, err
}

// milestoneSeeds reach M1-M3 only, on purpose: the measurement asks whether
// the fuzzer, starting from here, retains inputs that reach M4-M6.
var milestoneSeeds = [][]byte{
	{msRoutePutUser, 0, 0},                    // actor users-write@global; target unranked: M1
	{msRoutePutUser, 1, 0},                    // target users-write@global; actor nothing: M2
	{msRoutePutUser, 0, 0, 1, 1 + 4*1},        // + target secrets-rw@A: M1 M2 M3
	{msRouteRevokeSessions, 0, 0, 1, 1 + 4*1}, // same on revoke-sessions
}

// FuzzMixedPrincipalAuthorityMilestones is the milestone-emitting sequence
// variant. See the file comment and docs/fuzzing/milestones/admin-rank-ceiling.md.
func FuzzMixedPrincipalAuthorityMilestones(f *testing.F) {
	for _, s := range milestoneSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		ms := fuzzutil.MilestoneSet{Emit: milestonesEmit}
		if err := runMilestoneScenario(t, data, &ms); err != nil {
			t.Skip(err.Error())
		}
	})
}

var (
	milestoneCorpusDir = flag.String("milestone-corpus", "",
		"TestMilestoneReach: retained corpus dir to replay (e.g. $GOCACHE/fuzz/<pkg>/FuzzMixedPrincipalAuthorityMilestones)")
	milestoneReportTSV = flag.String("milestone-report", "", "TestMilestoneReach: also write the per-input table as TSV here")
)

// TestMilestoneReach is the milestone-reach report: it replays every input in
// -milestone-corpus through runMilestoneScenario (edges off; replay only
// records), prints which milestones each retained input reaches, and checks
// milestoneCriteria. Skipped without the flag, so `go test -tags milestones`
// never replays anything by accident.
func TestMilestoneReach(t *testing.T) {
	if *milestoneCorpusDir == "" {
		t.Skip("set -milestone-corpus=<dir> to replay a retained corpus")
	}
	entries, err := milestonereach.ReadCorpusDir(*milestoneCorpusDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("milestone-reach: replaying %d corpus files from %s", len(entries), *milestoneCorpusDir)
	rep := milestonereach.Report{Target: "FuzzMixedPrincipalAuthorityMilestones", Milestones: milestoneColumns}
	for i, e := range entries {
		row := milestonereach.Row{Name: e.Name, ModTime: e.ModTime}
		if e.Err != nil {
			row.Err = "decode: " + e.Err.Error()
			rep.Rows = append(rep.Rows, row)
			continue
		}
		ms := fuzzutil.MilestoneSet{}
		t.Run(e.Name, func(t *testing.T) {
			if err := runMilestoneScenario(t, e.Data, &ms); err != nil {
				row.Err = err.Error()
			}
		})
		row.Mask = ms.Mask()
		rep.Rows = append(rep.Rows, row)
		if (i+1)%25 == 0 {
			t.Logf("milestone-reach: %d/%d replayed", i+1, len(entries))
		}
	}
	var tbl strings.Builder
	if err := rep.WriteTable(&tbl); err != nil {
		t.Fatal(err)
	}
	t.Logf("milestone-reach table:\n%s", tbl.String())
	for _, m := range milestoneColumns {
		if first, ok := rep.FirstReach(m.ID); ok {
			t.Logf("milestone-reach: %s first reached by an input written at %s (unix %d)", m.Name, first.UTC().Format(time.RFC3339), first.Unix())
		} else {
			t.Logf("milestone-reach: %s reached by no retained input", m.Name)
		}
	}
	if *milestoneReportTSV != "" {
		f, err := os.Create(*milestoneReportTSV)
		if err != nil {
			t.Fatal(err)
		}
		if err := rep.WriteTSV(f); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		t.Logf("milestone-reach: TSV written to %s", *milestoneReportTSV)
	}
	for _, v := range milestonereach.Evaluate(rep, milestoneCriteria) {
		t.Log("milestone-reach criterion: " + v.String())
		if !v.Pass {
			t.Errorf("milestone-reach criterion not met: %s", v)
		}
	}
}

// TestMilestonePredicates_Table pins the pure predicate function on
// hand-built observations, one per milestone shape, including the
// near-misses that must NOT reach a milestone. It builds no world.
func TestMilestonePredicates_Table(t *testing.T) {
	gA, gB := core.Scope{ProjectID: 10}, core.Scope{ProjectID: 20}
	const uw, srw, sro, ra = 0, 1, 2, 3
	glob := core.Scope{}
	cases := []struct {
		name string
		obs  msObservation
		want []int
	}{
		{"nothing", msObservation{status: 403}, nil},
		{"gate only, unranked target", msObservation{actor: []msGrant{{uw, glob}}, status: 200},
			[]int{msGatePassed}},
		{"users.write at a project scope does not clear the global gate",
			msObservation{actor: []msGrant{{uw, gA}}, status: 403}, nil},
		{"ranked target, no gate", msObservation{target: []msGrant{{uw, glob}}, status: 403},
			[]int{msTargetRanked}},
		{"refused", msObservation{actor: []msGrant{{uw, glob}}, target: []msGrant{{srw, gA}}, status: 403, ceilingRefusals: 1},
			[]int{msGatePassed, msTargetRanked, msCeilingRefused}},
		{"passed, exact-scope cover", msObservation{actor: []msGrant{{uw, glob}, {srw, gA}}, target: []msGrant{{srw, gA}}, status: 200},
			[]int{msGatePassed, msTargetRanked, msCeilingPassedNontrivial}},
		{"passed, global grant covers a project-scoped target", msObservation{actor: []msGrant{{uw, glob}, {srw, glob}}, target: []msGrant{{srw, gA}}, status: 200},
			[]int{msGatePassed, msTargetRanked, msCeilingPassedNontrivial, msCrossScopeCover}},
		{"wrong-scope near miss: B uncovered, its secrets.read held at A", msObservation{actor: []msGrant{{uw, glob}, {srw, gA}}, target: []msGrant{{srw, gA}, {sro, gB}}, status: 403, ceilingRefusals: 1},
			[]int{msGatePassed, msTargetRanked, msCeilingRefused, msWrongScopeNearMiss}},
		{"one uncovered scope but the missing permission is held nowhere", msObservation{actor: []msGrant{{uw, glob}, {srw, gA}}, target: []msGrant{{srw, gA}, {ra, gB}}, status: 403, ceilingRefusals: 1},
			[]int{msGatePassed, msTargetRanked, msCeilingRefused}},
		{"wrong-scope holding with a single target scope is not M6", msObservation{actor: []msGrant{{uw, glob}, {sro, gA}}, target: []msGrant{{sro, gB}}, status: 403, ceilingRefusals: 1},
			[]int{msGatePassed, msTargetRanked, msCeilingRefused}},
		{"model says wrong-scope but the server did not refuse: no M6", msObservation{actor: []msGrant{{uw, glob}, {srw, gA}}, target: []msGrant{{srw, gA}, {sro, gB}}, status: 200},
			[]int{msGatePassed, msTargetRanked, msCeilingPassedNontrivial}},
		{"two target scopes, both uncovered: refused but not a near miss", msObservation{actor: []msGrant{{uw, glob}}, target: []msGrant{{srw, gA}, {ra, gB}}, status: 403, ceilingRefusals: 1},
			[]int{msGatePassed, msTargetRanked, msCeilingRefused}},
		{"a target global grant applies at its project scope too", msObservation{actor: []msGrant{{uw, glob}, {sro, gA}}, target: []msGrant{{ra, glob}, {sro, gA}}, status: 403, ceilingRefusals: 1},
			// both target scopes (global, A) carry roles.assign; the actor lacks it at both
			[]int{msGatePassed, msTargetRanked, msCeilingRefused}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var ms fuzzutil.MilestoneSet
			milestonePredicates(c.obs, &ms)
			var want uint16
			for _, id := range c.want {
				want |= 1 << id
			}
			if ms.Mask() != want {
				t.Fatalf("mask %06b, want %06b", ms.Mask(), want)
			}
		})
	}
}

// TestMilestoneModel_DenyDirection pins when the oracle asserts: no global
// users.write, or any uncovered target scope.
func TestMilestoneModel_DenyDirection(t *testing.T) {
	gA := core.Scope{ProjectID: 10}
	glob := core.Scope{}
	if !evalMilestoneModel(msObservation{}).mustDeny {
		t.Fatal("actor without users.write must be denied")
	}
	if evalMilestoneModel(msObservation{actor: []msGrant{{0, glob}}}).mustDeny {
		t.Fatal("users.write@global against an unranked target must not be asserted as deny")
	}
	if !evalMilestoneModel(msObservation{actor: []msGrant{{0, glob}}, target: []msGrant{{1, gA}}}).mustDeny {
		t.Fatal("an uncovered target scope must be asserted as deny")
	}
	if evalMilestoneModel(msObservation{actor: []msGrant{{0, glob}, {1, glob}}, target: []msGrant{{1, gA}}}).mustDeny {
		t.Fatal("a global grant covering the target's project permissions must not be asserted as deny")
	}
}

// TestDecodeMilestoneInput pins the input grammar the seeds and the
// milestone doc's worked examples rely on.
func TestDecodeMilestoneInput(t *testing.T) {
	if _, _, ok := decodeMilestoneInput(nil); ok {
		t.Fatal("empty input decoded")
	}
	route, steps, ok := decodeMilestoneInput([]byte{3, 0, 0, 1, 1 + 4*1, 7, 3 + 4*2, 9})
	if !ok || route != msRouteRevokeSessions {
		t.Fatalf("route %d ok %v", route, ok)
	}
	want := []msStep{{false, 0, msScopeGlobal}, {true, 1, msScopeA}, {true, 3, msScopeB}}
	if fmt.Sprint(steps) != fmt.Sprint(want) {
		t.Fatalf("steps %v, want %v (trailing odd byte ignored)", steps, want)
	}
	long := make([]byte, 1+2*(msMaxSteps+3))
	if _, steps, _ := decodeMilestoneInput(long); len(steps) != msMaxSteps {
		t.Fatalf("%d steps decoded, cap is %d", len(steps), msMaxSteps)
	}
	if numMilestones > fuzzutil.MaxMilestones || len(milestoneColumns) != numMilestones {
		t.Fatalf("milestone ids (%d) / columns (%d) out of step with fuzzutil.MaxMilestones (%d)",
			numMilestones, len(milestoneColumns), fuzzutil.MaxMilestones)
	}
}
