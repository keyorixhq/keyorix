package http

// TRIANGLE1: the four descriptions of the auth and session machinery held
// against each other, offline (committed files only, no learning, no server).
// Tool: scripts/fuzzing/triangulate. Table and classes:
// docs/fuzzing/triangulation.md. A disagreement with no row in
// docs/fuzzing/triangulation-allow.d fails the test, and so does a row whose
// disagreement is gone. What it does NOT check: that a side is right, or
// anything the committed snapshot's learner never reached.

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/mealy"
	"github.com/keyorixhq/keyorix/scripts/fuzzing/triangulate"
)

const (
	triangulateAllowDir = "../../docs/fuzzing/triangulation-allow.d"
	triangulateMapFile  = "../../docs/fuzzing/triangulation-formal-map.tsv"
	triangulateFormal   = "../../docs/formal/owed-audit"
	triangulateSpec     = "../../docs/formal/smt-decisions/SPEC.md"
)

var smtSectionRE = regexp.MustCompile(`(?m)^## ([A-Z])\.`)

// triangulateAll collects every disagreement. The mutate hook lets a test
// change the intended model before the comparison (red proof).
func triangulateAll(t *testing.T, intended, reviewed *mealy.Machine) []triangulate.Disagreement {
	t.Helper()
	learned, err := readAuthFSMBaseline(t).Machine()
	if err != nil {
		t.Fatal(err)
	}
	var claims []triangulate.Claim
	for _, c := range loadADRClaims(t) {
		claims = append(claims, triangulate.Claim{ID: c.id, Quote: c.quote, Sequence: c.sequence, Expected: c.expected, Status: c.status})
	}
	check := func(expected, obs string) error { return adrCheck(expected, obs, 0) }
	var all []triangulate.Disagreement
	add := func(d []triangulate.Disagreement, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, d...)
	}
	for _, p := range []struct {
		name string
		m    *mealy.Machine
	}{{"adr~intended", intended}, {"adr~reviewed", reviewed}, {"adr~learned", learned}} {
		d, agree, skipped := triangulate.ClaimDiffs(p.name, p.m, claims, check)
		t.Logf("%s: %d claims agree, %d disagree, %d not expressible in the alphabet", p.name, agree, len(d), skipped)
		all = append(all, d...)
	}
	add(triangulate.MachineDiffs("intended~learned", "learned", "intended", learned, intended))
	add(triangulate.MachineDiffs("reviewed~learned", "learned", "reviewed", learned, reviewed))
	raw, err := os.ReadFile(authFSMPropertiesPath)
	if err != nil {
		t.Fatal(err)
	}
	pf, err := mealy.ParsePropertyFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	add(triangulate.PropertyDiffs("intended~learned", "learned", "intended", learned, intended, pf))
	add(triangulate.PropertyDiffs("reviewed~learned", "learned", "reviewed", learned, reviewed, pf))
	all = append(all, triangulate.BoundDiffs("adr~intended", intended, claims)...)
	all = append(all, triangulate.BoundDiffs("adr~learned", learned, claims)...)

	formal, err := triangulate.LoadFormal(triangulateFormal)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := triangulate.LoadMap(triangulateMapFile)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := os.ReadFile(triangulateSpec)
	if err != nil {
		t.Fatal(err)
	}
	sections := map[string]bool{}
	for _, m := range smtSectionRE.FindAllStringSubmatch(string(spec), -1) {
		sections[m[1]] = true
	}
	add(triangulate.FormalDiffs(formal, rows, claims, sections))
	return all
}

func triangulateLint(t *testing.T, all []triangulate.Disagreement) (unlisted, stale []string) {
	t.Helper()
	allow, err := triangulate.LoadAllow(triangulateAllowDir)
	if err != nil {
		t.Fatal(err)
	}
	return triangulate.Lint(all, allow)
}

func TestTriangulate_NoUnlistedDisagreement(t *testing.T) {
	all := triangulateAll(t, intendedAuthFSM(), reviewedAuthFSM())
	allow, err := triangulate.LoadAllow(triangulateAllowDir)
	if err != nil {
		t.Fatal(err)
	}
	byClass, byPair := triangulate.Counts(all, allow)
	t.Logf("%d disagreements; by class %v; by pair %v", len(all), byClass, byPair)
	if path := os.Getenv("KEYORIX_TRIANGULATE_REPORT"); path != "" {
		var b strings.Builder
		for _, d := range all {
			a := allow[d.ID]
			fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", d.ID, d.Pair, a.Class, d.Subject, d.SideA, d.SideB, d.Witness, a.Reason)
		}
		if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	unlisted, stale := triangulate.Lint(all, allow)
	for _, id := range unlisted {
		t.Errorf("new disagreement with no allow-list row: %s (add docs/fuzzing/triangulation-allow.d/<name>.tsv: id, class, reason, after reading the code)", id)
	}
	for _, id := range stale {
		t.Errorf("allow-list row without a disagreement: %s (remove it; the sources agree now)", id)
	}
}

// TestTriangulate_LintFailsOnNewDisagreement is the red proof: a copy of the
// intended model with one transition changed produces disagreements the
// allow-list does not hold, and the lint reports them. Without the change the
// lint is clean (TestTriangulate_NoUnlistedDisagreement is green).
func TestTriangulate_LintFailsOnNewDisagreement(t *testing.T) {
	m := intendedAuthFSM()
	// logout from the initial state is refused in the model; make it accepted.
	a := -1
	for i, s := range m.Inputs {
		if s == symLogout {
			a = i
		}
	}
	m.Out[0][a] = "2xx/anon"
	unlisted, _ := triangulateLint(t, triangulateAll(t, m, reviewedAuthFSM()))
	if len(unlisted) == 0 {
		t.Fatal("a changed intended transition produced no unlisted disagreement: the lint is vacuous")
	}
	t.Logf("red proof: %d unlisted after the mutation, first %s", len(unlisted), unlisted[0])
}

// TestTriangulate_ReviewedVsLearnedAgreeWithoutForcedReset is the evidence
// behind the allow-list rows of the reviewed~learned pair: replace the
// forced-reset column of both machines with an identical self-loop and the
// reviewed model and the committed learned machine have no difference left
// (transitions or states). So every disagreement of that pair is downstream of
// that one input, the restricted-session cache window. Red when the neutralised
// column is left out (the pair then has rows; see the allow-list).
func TestTriangulate_ReviewedVsLearnedAgreeWithoutForcedReset(t *testing.T) {
	learned, err := readAuthFSMBaseline(t).Machine()
	if err != nil {
		t.Fatal(err)
	}
	reviewed := reviewedAuthFSM()
	a := -1
	for i, s := range reviewed.Inputs {
		if s == symForcedReset {
			a = i
		}
	}
	for _, m := range []*mealy.Machine{learned, reviewed} {
		for s := range m.Next {
			m.Next[s][a], m.Out[s][a] = s, "2xx/-"
		}
	}
	d, err := triangulate.MachineDiffs("reviewed~learned", "learned", "reviewed", learned, reviewed)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range d {
		t.Errorf("difference left without forced-reset: %s", x.Subject)
	}
}
