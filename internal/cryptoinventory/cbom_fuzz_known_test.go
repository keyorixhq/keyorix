package cryptoinventory

import (
	"strings"
	"testing"
)

func fzTwo(a1, a2 string, s1, s2 int, asym bool) Inventory {
	inv := Inventory{GeneratedAt: fzNow, Policy: DefaultPolicy()}
	for i, x := range []struct {
		alg string
		sz  int
	}{{a1, s1}, {a2, s2}} {
		a := Asset{ID: "a" + string(rune('0'+i)), Name: "n" + string(rune('0'+i)), Class: ClassKEK, Primitive: "ae",
			Algorithm: x.alg, KeySizeBits: x.sz, Storage: "s", Asymmetric: asym}
		a.Risk = inv.Policy.Assess(a, fzNow)
		inv.Assets = append(inv.Assets, a)
	}
	return inv
}

// only runs fn with every Known entry EXCEPT the one with this ID switched on,
// so a state that trips several classes still reaches the one under test.
func only(id string, fn func() string) string {
	saved := cbomKnowns
	cbomKnowns = nil
	for _, o := range saved {
		if o.ID != id {
			cbomKnowns = append(cbomKnowns, o)
		}
	}
	defer func() { cbomKnowns = saved }()
	return fn()
}

// There are no triaged, open findings of FuzzCBOMOutput left: #5675 and #5676
// are fixed and their Known entries deleted (their states live on as plain
// regression tests in cbom_algo_components_test.go and cbom_hardening_test.go).
// A new Known entry is added from an init() as
// cbomKnowns = append(cbomKnowns, cbomKnown{...}); each entry's reproducer runs
// with its own entry off and goes red when the finding is fixed (then: delete
// the entry and keep the state as a regression test).

func TestFuzzCBOMOutput_KnownFindingsReproduce(t *testing.T) {
	for _, k := range append([]cbomKnown(nil), cbomKnowns...) {
		got := only(k.ID, k.Repro)
		if !strings.HasPrefix(got, k.Prefix) {
			t.Errorf("known finding %s no longer reproduces (got %q): if fixed, delete the entry and keep the state as a regression seed", k.ID, got)
		}
		if got := k.Repro(); got != "" {
			t.Errorf("known finding %s: its reproducer is not suppressed with the Known entries on (got %q): When no longer matches the triaged cause", k.ID, got)
		}
	}
}
