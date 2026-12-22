package laws

import (
	"fmt"
	"slices"
	"sort"
	"testing"
)

// toySys is a grant table. Observation = sorted set of grants. bug makes
// "revoke" of principal 2 a no-op: a residual grant after grant+revoke.
type toySys struct {
	grants map[[2]int]bool
	bug    bool
	resets int
}

func newToy(bug bool) *toySys { return &toySys{grants: map[[2]int]bool{}, bug: bug} }

func (s *toySys) system() System {
	return System{
		Reset: func() { s.grants = map[[2]int]bool{}; s.resets++ },
		Apply: func(o Op) {
			k := [2]int{o.A, o.B}
			switch o.Kind {
			case "grant":
				s.grants[k] = true
			case "revoke":
				if s.bug && o.A == 2 {
					return
				}
				delete(s.grants, k)
			}
		},
	}
}

func (s *toySys) observe() string {
	var keys []string
	for k := range s.grants {
		keys = append(keys, fmt.Sprint(k))
	}
	sort.Strings(keys)
	return fmt.Sprint(keys)
}

var grantRevoke = Law{
	Name: "grant-revoke-cancel",
	Pair: func(p Params) ([]Op, []Op, bool) {
		return []Op{{Kind: "revoke", A: p.A, B: p.B}},
			[]Op{{Kind: "grant", A: p.A, B: p.B}, {Kind: "revoke", A: p.A, B: p.B}}, true
	},
}

func TestCheck_HoldsOnCorrectSystem(t *testing.T) {
	s := newToy(false)
	base := []Op{{Kind: "grant", A: 2, B: 1}, {Kind: "grant", A: 0, B: 0}}
	tail := []Op{{Kind: "grant", A: 1, B: 1}}
	f, applied := Check(s.system(), s.observe, grantRevoke, base, tail, Params{A: 2, B: 1})
	if f != nil || !applied {
		t.Fatalf("law must hold on a correct system (applied=%v): %v", applied, f)
	}
}

func TestCheck_ShrinksToShortestFailingSequence(t *testing.T) {
	s := newToy(true)
	noise := Op{Kind: "grant", A: 0, B: 0}
	base := []Op{noise, noise, {Kind: "grant", A: 1, B: 1}, noise, noise}
	tail := []Op{noise, {Kind: "grant", A: 1, B: 0}, noise}
	f, applied := Check(s.system(), s.observe, grantRevoke, base, tail, Params{A: 2, B: 1})
	if !applied || f == nil {
		t.Fatalf("planted residual grant must be found (applied=%v)", applied)
	}
	if len(f.Base) != 0 || len(f.Tail) != 0 {
		t.Fatalf("shrinking left noise: base=%s tail=%s", Format(f.Base), Format(f.Tail))
	}
	if f.Unstable {
		t.Fatalf("deterministic toy reported unstable")
	}
	if f.LhsObs == f.RhsObs {
		t.Fatalf("failure carries equal observations: %q", f.LhsObs)
	}
}

func TestCheck_ShrinkKeepsOpsTheFailureNeeds(t *testing.T) {
	// The bug only shows when a grant for principal 2 exists in base and the
	// law instance touches principal 1: law = "revoke of an absent grant is a
	// no-op" is not what this tests; instead use a law whose lhs/rhs reads
	// state the base created.
	s := newToy(true)
	law := Law{Name: "revoke-after-base", Pair: func(p Params) ([]Op, []Op, bool) {
		return []Op{{Kind: "revoke", A: 2, B: 1}}, nil, true
	}}
	// lhs revokes (2,1) (a no-op under the bug), rhs does nothing: they differ
	// only if base granted (2,1).
	needed := Op{Kind: "grant", A: 2, B: 1}
	noise := Op{Kind: "grant", A: 0, B: 0}
	f, _ := Check(s.system(), s.observe, law, []Op{noise, needed, noise}, nil, Params{})
	// With the bug both sides keep (2,1): equal, no failure.
	if f != nil {
		t.Fatalf("buggy revoke is equal to doing nothing: %v", f)
	}
	s.bug = false
	f, _ = Check(s.system(), s.observe, law, []Op{noise, needed, noise}, nil, Params{})
	if f == nil || !slices.Equal(f.Base, []Op{needed}) {
		t.Fatalf("want base shrunk to exactly the needed grant, got %v", f)
	}
}

func TestCheck_CongruenceSkipsWhenPairAlreadyDiffers(t *testing.T) {
	s := newToy(false)
	law := Law{Name: "not-neutral", Congruence: true, Pair: func(p Params) ([]Op, []Op, bool) {
		return nil, []Op{{Kind: "grant", A: 0, B: 0}}, true
	}}
	f, applied := Check(s.system(), s.observe, law, nil, []Op{{Kind: "grant", A: 1, B: 1}}, Params{})
	if f != nil || applied {
		t.Fatalf("congruence on a non-neutral pair must be not-applied, got applied=%v f=%v", applied, f)
	}
}

func TestCheck_CongruenceCatchesTailDivergence(t *testing.T) {
	// neutral = grant+revoke of principal 2 leaves a residual under the bug,
	// but the residual is invisible without a tail that observes it... here the
	// observation sees grants directly, so build a system whose observation
	// hides the residual until a "flush" op runs.
	hidden := map[int]bool{}
	var vis []int
	sys := System{
		Reset: func() { hidden = map[int]bool{}; vis = nil },
		Apply: func(o Op) {
			switch o.Kind {
			case "stash":
				hidden[o.A] = true
			case "flush":
				for k := range hidden {
					vis = append(vis, k)
				}
			}
		},
	}
	obs := func() string { s := slices.Clone(vis); slices.Sort(s); return fmt.Sprint(s) }
	law := Law{Name: "stash-is-neutral", Congruence: true, Pair: func(p Params) ([]Op, []Op, bool) {
		return nil, []Op{{Kind: "stash", A: 7}}, true
	}}
	f, applied := Check(sys, obs, law, nil, []Op{{Kind: "flush"}}, Params{})
	if !applied || f == nil {
		t.Fatalf("hidden divergence must surface through the tail (applied=%v)", applied)
	}
	if len(f.Tail) != 1 {
		t.Fatalf("tail must shrink to the flush, got %s", Format(f.Tail))
	}
}

func TestCheck_UnstableObservationIsReported(t *testing.T) {
	n := 0
	sys := System{Reset: func() {}, Apply: func(Op) {}}
	obs := func() string { n++; return fmt.Sprint(n) }
	law := Law{Name: "noise", Pair: func(Params) ([]Op, []Op, bool) { return nil, nil, true }}
	f, _ := Check(sys, obs, law, nil, nil, Params{})
	if f == nil {
		t.Fatalf("a nondeterministic observation must not pass silently")
	}
}

func TestCheck_PairRefusalIsNotApplied(t *testing.T) {
	law := Law{Name: "never", Pair: func(Params) ([]Op, []Op, bool) { return nil, nil, false }}
	f, applied := Check(System{}, nil, law, nil, nil, Params{})
	if f != nil || applied {
		t.Fatalf("refused pair must be not-applied")
	}
}
