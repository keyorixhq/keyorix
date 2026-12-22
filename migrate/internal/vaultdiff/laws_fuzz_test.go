package vaultdiff

// FuzzPolicyLaws decodes a rule set and one extra stanza from the bytes (the 7-byte records of
// gen.go: structure-aware, every input is a valid set) and checks laws L1-L6, L8 and the
// differential against the reference evaluator on the generator's boundary probes.
//
// Oracle: relations between answers of one evaluator plus agreement with the in-test reference
// (laws_ref_test.go). It does NOT verify answers against a real Vault, covers no context
// conditions or time windows, and probes only the paths Queries derives from the stanzas.

import (
	"strings"
	"testing"
)

// lawsFromBytes is the whole property: "" when every law holds.
func lawsFromBytes(e Evaluator, b []byte) string {
	recs := Decode(b)
	if len(recs) < 2 {
		return ""
	}
	extra, recs := recs[len(recs)-1], recs[:len(recs)-1]
	ps := Policies(recs)
	qs := Queries(Policies(append(append([]Rec{}, recs...), extra)))
	p := extra.Path()
	if m := checkLaws(e, ps, qs, p); m != "" {
		return m
	}
	if m := checkDiff(e, ps, qs); m != "" {
		return m
	}
	return checkNormalisation(ps, qs)
}

func lawSeeds() [][]byte {
	r := func(np bool, shape Shape, m, p, e, n, caps byte) Rec {
		return Rec{NewPolicy: np, Shape: shape, Mount: m, Project: p, Env: e, Name: n, Caps: caps}
	}
	const rd, dny = 1, 1 << 6 // read, deny bits of Capabilities
	return [][]byte{
		// allow then deny on one exact path (two policies), extra: allow at the same path
		Encode([]Rec{r(false, ShapeExact, 0, 0, 0, 0, rd), r(true, ShapeExact, 0, 0, 0, 0, dny), r(true, ShapeExact, 0, 0, 0, 0, rd)}),
		// deny on a project glob, specific allow below it, extra: env glob deny
		Encode([]Rec{r(false, ShapeProjectGlob, 0, 0, 0, 0, dny), r(false, ShapeEnvGlob, 0, 0, 1, 0, rd), r(true, ShapeEnvGlob, 0, 0, 1, 0, dny)}),
		// plus segments against literals
		Encode([]Rec{r(false, ShapePlusEnvGlob, 0, 0, 0, 0, rd), r(false, ShapeEnvGlob, 0, 0, 1, 0, dny), r(false, ShapePlusPlus, 0, 1, 1, 0, 2)}),
		// two same-path stanzas with different capabilities, extra with a templated form
		Encode([]Rec{r(false, ShapeExact, 1, 1, 1, 1, rd), r(true, ShapeExact, 1, 1, 1, 1, 2), r(false, ShapeTemplated, 1, 1, 1, 1, rd)}),
	}
}

func FuzzPolicyLaws(f *testing.F) {
	for _, s := range lawSeeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if m := lawsFromBytes(Local{}, b); m != "" {
			t.Fatal(m)
		}
	})
}

func TestPolicyLawsFuzz_SeedsPassOnLocal(t *testing.T) {
	for i, s := range lawSeeds() {
		if m := lawsFromBytes(Local{}, s); m != "" {
			t.Errorf("seed %d: %s", i, m)
		}
	}
}

// Red proof for the fuzz property: the planted evaluators are caught from the seed corpus alone.
func TestPolicyLawsFuzz_RedProof_SeedsCatchPlantedDefects(t *testing.T) {
	for name, e := range map[string]refEval{"allow-beats-deny": {allowBeatsDeny: true}, "last-wins": {lastWins: true}} {
		caught := ""
		for _, s := range lawSeeds() {
			if m := lawsFromBytes(e, s); m != "" {
				caught = m
				break
			}
		}
		if caught == "" {
			t.Errorf("%s: no seed catches it", name)
		}
	}
	if m := lawsFromBytes(refOK, lawSeeds()[0]); m != "" {
		t.Errorf("green side: %s", m)
	}
}

// The minimal rule set printed on failure really is minimal: a planted defect shrinks to the two
// conflicting stanzas.
func TestPolicyLaws_ShrinkPrintsMinimalRuleSet(t *testing.T) {
	e := refEval{allowBeatsDeny: true}
	qs := lawQueries(2)
	ps := one(Stanza{"b/*", capsAllow2}, Stanza{"a", capsAllow}, Stanza{"a/+", capsAllow2}, Stanza{"a", capsDeny})
	if checkLaws(e, ps, qs, "a") == "" {
		t.Fatal("fixture is not a failing set")
	}
	min := shrink(ps, func(c []Policy) bool { return checkLaws(e, c, qs, "a") != "" })
	if n := strings.Count(min, "path "); n > 2 {
		t.Fatalf("not minimal (%d stanzas):\n%s", n, min)
	}
}
