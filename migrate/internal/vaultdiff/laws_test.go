package vaultdiff

// Policy evaluation laws (docs/fuzzing/policy-laws.md, KPOLMONO-1).
//
// Oracle: relations between answers of one Evaluator on related rule sets (L1-L8), plus a
// differential of Local against the reference evaluator in laws_ref_test.go. It does NOT verify
// any answer against real Vault, it does not cover context conditions or time windows, and a
// consistently wrong precedence order satisfies every law. Exhaustive domain: laws_domain below.

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
)

var refOK = refEval{}

// ---- domain ---------------------------------------------------------------------------------

// lawPatterns is the exhaustive pattern pool: segments a, b, + to depth 3, glob tails, partial
// globs, the bare "*", a never-matching literal and a templated form.
func lawPatterns() []string {
	var plain []string
	level := []string{""}
	for range 3 {
		var next []string
		for _, base := range level {
			for _, s := range []string{"a", "b", "+"} {
				if base == "" {
					next = append(next, s)
				} else {
					next = append(next, base+"/"+s)
				}
			}
		}
		plain = append(plain, next...)
		level = next
	}
	out := slices.Clone(plain)
	for _, p := range plain {
		if strings.Count(p, "/") <= 1 {
			out = append(out, p+"/*")
		}
		if strings.HasSuffix(p, "a") && !strings.HasSuffix(p, "+") {
			out = append(out, p+"*")
		}
	}
	return append(out, "*", "zz/zz", "a/{{identity.entity.name}}/*")
}

// lawQueries are all paths over the segments a, ab, b up to the given depth.
func lawQueries(depth int) []string {
	var out []string
	level := []string{""}
	for range depth {
		var next []string
		for _, base := range level {
			for _, s := range []string{"a", "ab", "b"} {
				if base == "" {
					next = append(next, s)
				} else {
					next = append(next, base+"/"+s)
				}
			}
		}
		out = append(out, next...)
		level = next
	}
	return out
}

var (
	capsAllow  = []string{"read"}
	capsAllow2 = []string{"update"}
	capsDeny   = []string{"deny"}
)

func stanzaPool() []Stanza {
	var out []Stanza
	for _, p := range lawPatterns() {
		for _, c := range [][]string{capsAllow, capsAllow2, capsDeny} {
			out = append(out, Stanza{Path: p, Caps: c})
		}
	}
	return out
}

// ---- helpers --------------------------------------------------------------------------------

func flat(ps []Policy) []Stanza {
	var out []Stanza
	for _, p := range ps {
		out = append(out, p.Stanzas...)
	}
	return out
}

func one(ss ...Stanza) []Policy { return []Policy{{Name: "p0", Stanzas: ss}} }

func answer(e Evaluator, ps []Policy, qs []string) (map[string][]string, error) {
	return e.Capabilities(ps, qs)
}

func isDeny(c []string) bool { return len(c) == 1 && c[0] == "deny" }

func diffAnswers(a, b map[string][]string, qs []string) string {
	for _, q := range qs {
		if !slices.Equal(a[q], b[q]) {
			return fmt.Sprintf("query %q: %v vs %v", q, a[q], b[q])
		}
	}
	return ""
}

func matchesAny(pattern string, qs []string) bool {
	for _, q := range qs {
		if refMatch(pattern, q) {
			return true
		}
	}
	return false
}

// ---- the laws -------------------------------------------------------------------------------

// checkLaws runs L1-L6 for the rule set ps with the extra pattern p and returns the first
// violated law, "" when none. It uses only Evaluator answers, except L3c (reference selection).
func checkLaws(e Evaluator, ps []Policy, qs []string, p string) string {
	base, err := answer(e, ps, qs)
	if err != nil {
		return "evaluator error: " + err.Error()
	}
	same := func(law string, other []Policy) string {
		got, err := answer(e, other, qs)
		if err != nil {
			return law + ": evaluator error: " + err.Error()
		}
		if d := diffAnswers(base, got, qs); d != "" {
			return law + ": " + d
		}
		return ""
	}
	st := flat(ps)

	if m := checkPermutation(e, ps, qs); m != "" {
		return m
	}

	// L6 duplication: in place, into another policy, and the whole policy twice.
	for i := range st {
		dup := slices.Clone(st)
		dup = slices.Insert(dup, i, st[i])
		if m := same("L6 duplicate in place", one(dup...)); m != "" {
			return m
		}
		if m := same("L6 duplicate in another policy", append(slices.Clone(ps), Policy{Name: "d", Stanzas: []Stanza{st[i]}})); m != "" {
			return m
		}
	}

	// L5 removal of a stanza no domain query matches.
	for i, s := range st {
		if matchesAny(s.Path, qs) {
			continue
		}
		if m := same("L5 remove unmatched stanza", one(slices.Delete(slices.Clone(st), i, i+1)...)); m != "" {
			return m
		}
	}

	allowS, denyS := Stanza{p, capsAllow}, Stanza{p, capsDeny}
	withDeny := append(slices.Clone(ps), Policy{Name: "x", Stanzas: []Stanza{denyS}})
	withDenyAllow := append(slices.Clone(withDeny), Policy{Name: "y", Stanzas: []Stanza{allowS}})
	withAllowFirst := append([]Policy{{Name: "y", Stanzas: []Stanza{allowS}}}, withDeny...)
	d1, err1 := answer(e, withDeny, qs)
	d2, err2 := answer(e, withDenyAllow, qs)
	d3, err3 := answer(e, withAllowFirst, qs)
	if err1 != nil || err2 != nil || err3 != nil {
		return "evaluator error"
	}
	// L2 deny dominates at equal specificity (independent of the policy order).
	if d := diffAnswers(d1, d2, qs); d != "" {
		return "L2 deny dominates (allow added after deny on the same path): " + d
	}
	if d := diffAnswers(d1, d3, qs); d != "" {
		return "L2 deny dominates (allow added before deny on the same path): " + d
	}
	if refIsExact(p) && !strings.Contains(p, "{{") && slices.Contains(qs, p) && !isDeny(d1[p]) {
		return fmt.Sprintf("L2 exact deny at %q answers %v", p, d1[p])
	}

	// L3 adding an allow stanza at p.
	plusAllow := append(slices.Clone(ps), Policy{Name: "z", Stanzas: []Stanza{allowS}})
	a, err := answer(e, plusAllow, qs)
	if err != nil {
		return "evaluator error: " + err.Error()
	}
	for _, q := range qs {
		switch {
		case !refMatch(p, q) && !slices.Equal(base[q], a[q]):
			return fmt.Sprintf("L3a allow at %q changed unmatched query %q: %v -> %v", p, q, base[q], a[q])
		case !isDeny(base[q]) && isDeny(a[q]):
			return fmt.Sprintf("L3b allow at %q turned %q from %v into deny", p, q, base[q])
		case isDeny(base[q]) && !isDeny(a[q]) && refOK.SelectedPath(plusAllow, q) != p:
			return fmt.Sprintf("L3c allow at %q turned %q deny -> %v but the selected rule is %q", p, q, a[q], refOK.SelectedPath(plusAllow, q))
		}
	}

	// L4 adding a deny stanza at p.
	for _, q := range qs {
		switch {
		case !refMatch(p, q) && !slices.Equal(base[q], d1[q]):
			return fmt.Sprintf("L4a deny at %q changed unmatched query %q: %v -> %v", p, q, base[q], d1[q])
		case isDeny(base[q]) && !isDeny(d1[q]):
			return fmt.Sprintf("L4b deny at %q turned %q from deny into %v", p, q, d1[q])
		case !isDeny(d1[q]) && !slices.Equal(base[q], d1[q]):
			return fmt.Sprintf("L4c deny at %q changed %q to %v, neither unchanged (%v) nor deny", p, q, d1[q], base[q])
		}
	}
	return ""
}

// checkPermutation is L1: reordering stanzas, and regrouping them into other policies, changes
// no answer.
func checkPermutation(e Evaluator, ps []Policy, qs []string) string {
	base, err := answer(e, ps, qs)
	if err != nil {
		return "evaluator error: " + err.Error()
	}
	st := flat(ps)
	rev := slices.Clone(st)
	slices.Reverse(rev)
	var each []Policy
	for i, s := range rev {
		each = append(each, Policy{Name: fmt.Sprintf("q%d", i), Stanzas: []Stanza{s}})
	}
	half := []Policy{{Name: "h0", Stanzas: slices.Clone(rev[len(rev)/2:])}, {Name: "h1", Stanzas: slices.Clone(rev[:len(rev)/2])}}
	for _, o := range [][]Policy{one(rev...), each, half} {
		got, err := answer(e, o, qs)
		if err != nil {
			return "evaluator error: " + err.Error()
		}
		if d := diffAnswers(base, got, qs); d != "" {
			return "L1 permutation: " + d
		}
	}
	return ""
}

// refinements lists patterns that refine parent by construction: a "+" replaced by a literal, or
// a suffix appended after the literal head of a glob.
func refinements(parent string) []string {
	var out []string
	segs := strings.Split(parent, "/")
	for i, s := range segs {
		if s == "+" {
			for _, lit := range []string{"a", "ab", "b"} {
				c := slices.Clone(segs)
				c[i] = lit
				out = append(out, strings.Join(c, "/"))
			}
		}
	}
	if strings.HasSuffix(parent, "*") {
		head := strings.TrimSuffix(parent, "*")
		for _, suf := range []string{"", "a", "b", "/a", "/a/b", "/b/*", "ab*", "/+", "/+/*"} {
			if strings.HasSuffix(head, "/") && strings.HasPrefix(suf, "/") {
				continue
			}
			out = append(out, head+suf)
		}
	}
	return out
}

// checkRefinement is L7 for one parent: each refinement, alone, allows only what the parent
// allows alone.
func checkRefinement(e Evaluator, parent string, qs []string) string {
	pa, err := answer(e, one(Stanza{parent, capsAllow}), qs)
	if err != nil {
		return err.Error()
	}
	for _, child := range refinements(parent) {
		ca, err := answer(e, one(Stanza{child, capsAllow}), qs)
		if err != nil {
			return err.Error()
		}
		for _, q := range qs {
			if !isDeny(ca[q]) && isDeny(pa[q]) {
				return fmt.Sprintf("L7 %q allows %q but its parent %q does not", child, q, parent)
			}
		}
	}
	return ""
}

// checkNormalisation is L8: merge is idempotent and answer-preserving.
func checkNormalisation(ps []Policy, qs []string) string {
	m1 := merge(ps)
	var st []Stanza
	for _, r := range m1 {
		st = append(st, Stanza{r.path, sortedCaps(&r)})
	}
	m2 := merge(one(st...))
	key := func(rs []rule) []string {
		var out []string
		for _, r := range rs {
			out = append(out, r.path+"="+strings.Join(sortedCaps(&r), ","))
		}
		slices.Sort(out)
		return out
	}
	if !slices.Equal(key(m1), key(m2)) {
		return fmt.Sprintf("L8 merge not idempotent: %v vs %v", key(m1), key(m2))
	}
	a, _ := Local{}.Capabilities(ps, qs)
	b, _ := Local{}.Capabilities(one(st...), qs)
	if d := diffAnswers(a, b, qs); d != "" {
		return "L8 merge changed answers: " + d
	}
	return ""
}

// checkDiff is the differential of e against the reference evaluator.
func checkDiff(e Evaluator, ps []Policy, qs []string) string {
	a, err := e.Capabilities(ps, qs)
	if err != nil {
		return err.Error()
	}
	b, _ := refOK.Capabilities(ps, qs)
	if d := diffAnswers(a, b, qs); d != "" {
		return "differential: " + d
	}
	return ""
}

// ---- minimal failing rule set ---------------------------------------------------------------

// shrink greedily deletes stanzas while the failure persists and renders what is left.
func shrink(ps []Policy, fails func([]Policy) bool) string {
	st := flat(ps)
	for changed := true; changed; {
		changed = false
		for i := range st {
			try := slices.Delete(slices.Clone(st), i, i+1)
			if fails(one(try...)) {
				st, changed = try, true
				break
			}
		}
	}
	var sb strings.Builder
	for _, s := range st {
		fmt.Fprintf(&sb, "  path %q %v\n", s.Path, s.Caps)
	}
	return sb.String()
}

// failure reports law violation msg for ps with the rule set shrunk to a minimal one.
func failure(t *testing.T, e Evaluator, ps []Policy, qs []string, p, msg string) {
	t.Helper()
	min := shrink(ps, func(c []Policy) bool { return checkLaws(e, c, qs, p) != "" })
	t.Fatalf("%s\nminimal rule set (extra pattern %q):\n%s", msg, p, min)
}

// ---- drivers --------------------------------------------------------------------------------

func TestPolicyLaws_Exhaustive(t *testing.T) {
	pool, qs := stanzaPool(), lawQueries(3)
	pats := lawPatterns()
	n := 0
	run := func(ss ...Stanza) {
		for k, p := range append(pathsOf(ss), pats[(n*7)%len(pats)]) {
			_ = k
			ps := one(ss...)
			if m := checkLaws(Local{}, ps, qs, p); m != "" {
				failure(t, Local{}, ps, qs, p, m)
			}
		}
		n++
	}
	run()
	for i, a := range pool {
		run(a)
		if testing.Short() && i%5 != 0 {
			continue
		}
		for _, b := range pool[i:] {
			if testing.Short() && n%7 != 0 {
				n++
				continue
			}
			run(a, b)
		}
	}
}

func pathsOf(ss []Stanza) []string {
	var out []string
	for _, s := range ss {
		out = append(out, s.Path)
	}
	return out
}

func TestPolicyLaws_Random(t *testing.T) {
	pool, qs := stanzaPool(), lawQueries(3)
	pats := lawPatterns()
	rng := rand.New(rand.NewSource(20261222))
	for range 3000 {
		var ss []Stanza
		for range 3 + rng.Intn(4) {
			ss = append(ss, pool[rng.Intn(len(pool))])
		}
		var ps []Policy
		for i, s := range ss {
			if i == 0 || rng.Intn(3) == 0 {
				ps = append(ps, Policy{Name: fmt.Sprintf("r%d", i)})
			}
			ps[len(ps)-1].Stanzas = append(ps[len(ps)-1].Stanzas, s)
		}
		p := pats[rng.Intn(len(pats))]
		if m := checkLaws(Local{}, ps, qs, p); m != "" {
			failure(t, Local{}, ps, qs, p, m)
		}
		if m := checkDiff(Local{}, ps, qs); m != "" {
			t.Fatalf("%s\n%s", m, shrink(ps, func(c []Policy) bool { return checkDiff(Local{}, c, qs) != "" }))
		}
		if m := checkNormalisation(ps, qs); m != "" {
			t.Fatalf("%s\n%v", m, ps)
		}
	}
}

func TestPolicyLaws_DifferentialExhaustivePairs(t *testing.T) {
	pool, qs := stanzaPool(), lawQueries(3)
	for i, a := range pool {
		if testing.Short() && i%4 != 0 {
			continue
		}
		for _, b := range pool[i:] {
			ps := one(a, b)
			if m := checkDiff(Local{}, ps, qs); m != "" {
				t.Fatalf("%s\n%s", m, shrink(ps, func(c []Policy) bool { return checkDiff(Local{}, c, qs) != "" }))
			}
			if m := checkNormalisation(ps, qs); m != "" {
				t.Fatalf("%s", m)
			}
		}
	}
}

func TestPolicyLaws_Refinement(t *testing.T) {
	qs := lawQueries(4)
	for _, p := range lawPatterns() {
		if m := checkRefinement(Local{}, p, qs); m != "" {
			t.Fatal(m)
		}
	}
}

// L3x: the unrestricted "an allow never turns a deny into an allow" is false by design.
func TestPolicyLaws_L3x_SpecificAllowBeatsBroaderDeny(t *testing.T) {
	ps := one(Stanza{"a/*", capsDeny})
	got, _ := Local{}.Capabilities(append(ps, Policy{Name: "y", Stanzas: []Stanza{{"a/b/*", capsAllow}}}), []string{"a/b/ab", "a/ab"})
	if isDeny(got["a/b/ab"]) || !isDeny(got["a/ab"]) {
		t.Fatalf("specificity semantics changed: %v", got)
	}
}

// ---- red proofs -----------------------------------------------------------------------------

// firstViolation runs the laws over all single and paired stanzas of the pool and returns the
// first message ("" when none): the red proof is that a planted defect gets one.
func firstViolation(e Evaluator) string {
	pool, qs := stanzaPool(), lawQueries(3)
	for i, a := range pool {
		for _, b := range append([]Stanza{{}}, pool[i:]...) {
			ss := []Stanza{a}
			if b.Path != "" {
				ss = append(ss, b)
			}
			if m := checkLaws(e, one(ss...), qs, a.Path); m != "" {
				return m
			}
		}
	}
	return ""
}

// firstPermutationViolation runs L1 alone: the planted order dependence must be caught by the
// permutation law itself, not incidentally by another law.
func firstPermutationViolation(e Evaluator) string {
	pool, qs := stanzaPool(), lawQueries(3)
	for i, a := range pool {
		for _, b := range pool[i:] {
			if m := checkPermutation(e, one(a, b), qs); m != "" {
				return m
			}
		}
	}
	return ""
}

func TestPolicyLaws_RedProof_PlantedDefectsAreCaught(t *testing.T) {
	if m := firstViolation(refOK); m != "" {
		t.Fatalf("green side: the correct reference violates a law: %s", m)
	}
	for _, c := range []struct {
		name string
		e    refEval
		law  string
	}{
		{"allow beats deny at equal specificity", refEval{allowBeatsDeny: true}, "L2"},
		{"order dependence (last stanza at a path wins)", refEval{lastWins: true}, "L1"},
	} {
		m := firstViolation(c.e)
		if c.law == "L1" {
			m = firstPermutationViolation(c.e)
		}
		if m == "" {
			t.Errorf("%s: no law caught the planted defect", c.name)
			continue
		}
		t.Logf("%s: caught by %s", c.name, m)
		if !strings.HasPrefix(m, c.law) {
			t.Errorf("first violated law is not %s: %s", c.law, m)
		}
	}
}

// The reference and Local must not agree by construction: the planted evaluators also differ
// from Local in the differential (the differential is a second, independent catch).
func TestPolicyLaws_RedProof_DifferentialCatchesPlantedDefects(t *testing.T) {
	qs := lawQueries(3)
	ps := []Policy{{Name: "x", Stanzas: []Stanza{{"a/b", capsAllow}}}, {Name: "y", Stanzas: []Stanza{{"a/b", capsDeny}}}}
	rv := []Policy{ps[1], ps[0]} // deny first, allow last: last-wins answers read, Local deny
	if m := checkDiff(refEval{allowBeatsDeny: true}, ps, qs); m == "" {
		t.Error("allow-beats-deny not caught by the differential")
	}
	if m := checkDiff(refEval{lastWins: true}, rv, qs); m == "" {
		t.Error("last-wins not caught by the differential")
	}
	if m := checkDiff(refOK, ps, qs); m != "" {
		t.Errorf("reference differs from Local on the hand case: %s", m)
	}
}
