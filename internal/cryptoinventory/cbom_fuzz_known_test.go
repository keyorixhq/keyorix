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

// unfiltered runs fn with every Known entry switched off.
func unfiltered(fn func() string) string {
	saved := cbomKnowns
	cbomKnowns = nil
	defer func() { cbomKnowns = saved }()
	return fn()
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

// Triaged, still-open findings of FuzzCBOMOutput (ECBOM1). Each entry's
// reproducer runs with its own entry off and goes red when the finding is
// fixed (then: delete the entry and keep the state as a regression seed).
func init() {
	st := func(inv Inventory) func() string { return func() string { return evaluate(inv) } }
	dup := fzTwo("AES", "AES", 256, 256, false)
	dup.Assets[1].ID, dup.Assets[1].Name = dup.Assets[0].ID, dup.Assets[0].Name
	dupDiff := dup
	dupDiff.Assets = append([]Asset(nil), dup.Assets...)
	dupDiff.Assets[1].Name = "different"
	dupDiff.Assets[1].ID = dup.Assets[0].ID
	bogus := fzTwo("X", "Y", 256, 256, false)
	bogus.Assets[0].Primitive = "bogus"
	cbomKnowns = append(cbomKnowns,
		cbomKnown{ID: "ECBOM1-SLUG-COLLISION", Class: "DEFECT", Prefix: "C5/algorithm-ref-resolves-to-other-algorithm",
			Repro: st(fzTwo("AES-256-GCM", "aes 256 gcm", 256, 256, false))},
		cbomKnown{ID: "ECBOM1-ALGO-MERGE-ORDER", Class: "DEFECT", Prefix: "C3/order-dependent-algorithm-merge",
			Repro: st(fzTwo("RSA", "RSA", 2048, 4096, true))},
		cbomKnown{ID: "ECBOM1-ALGO-PARAMSET-OTHER-ASSET", Class: "DEFECT", Prefix: "C5/algorithm-parameterset-of-other-asset",
			Repro: st(fzTwo("RSA", "RSA", 2048, 4096, true))},
		cbomKnown{ID: "ECBOM1-PRIMITIVE-PASSTHROUGH", Class: "HARDENING", Prefix: "C2/schema-primitive-not-in-enum", Repro: st(bogus)},
		cbomKnown{ID: "ECBOM1-UNKNOWN-ALGO-PRIMITIVE-MERGED", Class: "DEFECT", Prefix: "C5/algorithm-primitive-of-other-asset",
			Repro: st(fzBuild(Inputs{EncryptionEnabled: true, KeyProvider: "hsm-xyz", KeyProviderRef: "r",
				Backup: &BackupInput{EncryptionEnabled: true, ShamirShareFiles: 2}}, DefaultPolicy(), fzNow))},
		cbomKnown{ID: "ECBOM1-DUP-ASSET-ID-SCHEMA", Class: "HARDENING", Prefix: "C2/schema-duplicate-components", Repro: st(dup)},
		cbomKnown{ID: "ECBOM1-DUP-ASSET-ID", Class: "HARDENING", Prefix: "C4/asset-duplicated-", Repro: st(dupDiff)},
		cbomKnown{ID: "ECBOM1-DUP-ASSET-ID-REF", Class: "HARDENING", Prefix: "C5/duplicate-bom-ref", Repro: st(dupDiff)},
		cbomKnown{ID: "ECBOM1-UNSIZED-RSA-SCORED-BELOW-1BIT", Class: "HARDENING", Prefix: "C8/non-monotone-unsized",
			Repro: func() string { return monotone("RSA", true, []int{0, 1}) }},
	)
}

func TestFuzzCBOMOutput_KnownFindingsReproduce(t *testing.T) {
	for _, k := range append([]cbomKnown(nil), cbomKnowns...) {
		got := only(k.ID, k.Repro)
		if !strings.HasPrefix(got, k.Prefix) {
			t.Errorf("known finding %s no longer reproduces (got %q): if fixed, delete the entry and keep the state as a regression seed", k.ID, got)
		}
	}
}
