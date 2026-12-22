package identcanon

import (
	"strings"
	"testing"
)

// fake is an in-memory kind. uniq and look pick the comparison each side uses;
// deny picks the comparison the policy side uses to decide "this is X".
type fake struct {
	uniq, look func(a, b string) bool
	denyMatch  func(a, b string) bool // does a deny-list entry match this name
	names      []string               // created, id = index+1
	allowAll   bool                   // planted: deny-list miss means allow
}

func exact(a, b string) bool { return a == b }
func fold(a, b string) bool  { return strings.EqualFold(a, b) }

func (f *fake) Kind() string { return "fake" }
func (f *fake) MaxLen() int  { return 64 }
func (f *fake) Create(n string) (uint, Outcome, error) {
	for _, e := range f.names {
		if f.uniq(e, n) {
			return 0, Duplicate, nil
		}
	}
	f.names = append(f.names, n)
	return uint(len(f.names)), Created, nil
}
func (f *fake) Lookup(n string) (Found, error) {
	for i, e := range f.names {
		if f.look(e, n) {
			return Found{true, uint(i + 1), e}, nil
		}
	}
	return Found{}, nil
}

// Denied: the operation resolves the name with look; the policy denies only the
// names its denyMatch recognises as the protected first object.
func (f *fake) Denied(n string) (Allow, error) {
	fd, _ := f.Lookup(n)
	if !fd.OK {
		return Allow{Applicable: true}, nil
	}
	protected := len(f.names) > 0 && f.denyMatch(f.names[0], n)
	return Allow{Applicable: true, Allowed: !protected, Resolved: fd.ID}, nil
}

func run(t *testing.T, mk func() *fake, base string) (all []Violation) {
	t.Helper()
	for _, v := range Variants(base, 64) {
		viol, _, err := Check(mk(), base, v)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, viol...)
	}
	return all
}

func classes(vs []Violation) map[string]int {
	m := map[string]int{}
	for _, v := range vs {
		m[v.Class]++
	}
	return m
}

// Green on a known-good case: lookup, uniqueness and policy all agree (all fold).
func TestOracle_ConsistentKindIsClean(t *testing.T) {
	for _, mk := range []func() *fake{
		func() *fake { return &fake{uniq: fold, look: fold, denyMatch: fold} },
		func() *fake { return &fake{uniq: exact, look: exact, denyMatch: exact} },
	} {
		if v := run(t, mk, "Alpha7"); len(v) != 0 {
			t.Fatalf("consistent kind reported %d violations, first: %s", len(v), v[0])
		}
	}
}

// Red proof (the one the task names): a case-insensitive lookup next to a
// case-sensitive uniqueness check.
func TestOracle_PlantedCaseInsensitiveLookupOverCaseSensitiveUniqueness(t *testing.T) {
	v := run(t, func() *fake { return &fake{uniq: exact, look: fold, denyMatch: fold} }, "Alpha7")
	if classes(v)[SplitIdentity] == 0 {
		t.Fatal("planted lookup/uniqueness split not reported")
	}
	// The reverse split: uniqueness folds, lookup does not.
	r := run(t, func() *fake { return &fake{uniq: fold, look: exact, denyMatch: exact} }, "Alpha7")
	if classes(r)[SplitIdentity] == 0 {
		t.Fatal("planted reverse split not reported")
	}
}

// Red proof for POLICY-SHADOW: the operation resolves by folding, the policy
// matches exactly, so "ALPHA7" reaches the object the policy protects.
func TestOracle_PlantedPolicyShadow(t *testing.T) {
	v := run(t, func() *fake { return &fake{uniq: fold, look: fold, denyMatch: exact} }, "Alpha7")
	if classes(v)[PolicyShadow] == 0 {
		t.Fatal("planted policy shadow not reported")
	}
}

// Red proof for CROSSED-OBJECT, on a pure observation: both objects exist and a
// lookup of Y answers with X's object.
func TestOracle_PlantedCrossedObject(t *testing.T) {
	v := Violations(Obs{Kind: "k", X: "a", Y: "b", XID: 1, YID: 2, YOutcome: Created,
		YBefore: Found{}, XAfter: Found{true, 1, "a"}, YAfter: Found{true, 1, "a"}})
	if classes(v)[CrossedObject] == 0 {
		t.Fatal("crossed object not reported")
	}
}

// The generator is deterministic, never returns the base, and covers each class.
func TestVariants_ShapeAndCoverage(t *testing.T) {
	a, b := Variants("proj/café/fine1", 255), Variants("proj/café/fine1", 255)
	if len(a) != len(b) {
		t.Fatal("not deterministic")
	}
	want := []string{"case-upper", "nfd", "ligature-fi", "fullwidth", "trailing-slash", "double-slash-inner", "dot-prefix", "dotdot",
		"pct-all", "pct-double", "zw-200B-mid", "bidi-202E-end", "ws-lead-0", "ctl-00-end", "len-at-limit", "len-over-limit"}
	have := map[string]string{}
	for i, v := range a {
		if v.Value == "proj/café/fine1" {
			t.Fatalf("base returned as variant %s", v.Class)
		}
		if b[i] != v {
			t.Fatal("not deterministic")
		}
		have[v.Class] = v.Value
	}
	for _, w := range want {
		if _, ok := have[w]; !ok {
			t.Errorf("missing class %s", w)
		}
	}
	// NFKC/NFKD only differ from base when it holds a compatibility character.
	seen := false
	for _, v := range Variants("a\ufb01b", 0) {
		seen = seen || v.Class == "nfkc"
	}
	if !seen {
		t.Error("no nfkc variant for a base with a compatibility character")
	}
	if len(have["len-at-limit"]) != 255 || len(have["len-over-limit"]) != 256 {
		t.Errorf("limit variants have wrong length")
	}
}
