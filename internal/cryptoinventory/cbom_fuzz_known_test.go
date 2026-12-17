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
		cbomKnown{ID: "ECBOM1-SLUG-COLLISION", Class: "DEFECT", Issue: 5675, Prefix: "C5/algorithm-ref-resolves-to-other-algorithm",
			When: slugCollision, Repro: st(fzTwo("AES-256-GCM", "aes 256 gcm", 256, 256, false))},
		cbomKnown{ID: "ECBOM1-SIGALG-SLUG-COLLISION", Class: "DEFECT", Issue: 5675, Prefix: "C5/sigalg-ref-resolves-to-other-algorithm",
			When: sigSlugCollision, Repro: st(fzCerts("SHA256-RSA", "sha256 rsa"))},
		cbomKnown{ID: "ECBOM1-ALGO-MERGE-ORDER", Class: "DEFECT", Issue: 5675, Prefix: "C3/order-dependent-algorithm-merge",
			Repro: st(fzTwo("RSA", "RSA", 2048, 4096, true))}, // gated by the harmonise re-check in evaluate
		cbomKnown{ID: "ECBOM1-ALGO-PARAMSET-OTHER-ASSET", Class: "DEFECT", Issue: 5675, Prefix: "C5/algorithm-parameterset-of-other-asset",
			When: firstWins(fzParamSet), Repro: st(fzTwo("RSA", "RSA", 2048, 4096, true))},
		cbomKnown{ID: "ECBOM1-PRIMITIVE-PASSTHROUGH", Class: "HARDENING", Issue: 5676, Prefix: "C2/schema-primitive-not-in-enum",
			When: firstWins(func(a Asset) string { return a.Primitive }), Repro: st(bogus)},
		cbomKnown{ID: "ECBOM1-UNKNOWN-ALGO-PRIMITIVE-MERGED", Class: "DEFECT", Issue: 5675, Prefix: "C5/algorithm-primitive-of-other-asset",
			When: firstWins(fzPrim),
			Repro: st(fzBuild(Inputs{EncryptionEnabled: true, KeyProvider: "hsm-xyz", KeyProviderRef: "r",
				Backup: &BackupInput{EncryptionEnabled: true, ShamirShareFiles: 2}}, DefaultPolicy(), fzNow))},
		cbomKnown{ID: "ECBOM1-DUP-ASSET-ID-SCHEMA", Class: "HARDENING", Issue: 5676, Prefix: "C2/schema-duplicate-components",
			When: dupInputID, Repro: st(dup)},
		cbomKnown{ID: "ECBOM1-DUP-ASSET-ID", Class: "HARDENING", Issue: 5676, Prefix: "C4/asset-duplicated-",
			When: dupInputID, Repro: st(dupDiff)},
		cbomKnown{ID: "ECBOM1-DUP-ASSET-ID-REF", Class: "HARDENING", Issue: 5676, Prefix: "C5/duplicate-bom-ref",
			When: dupInputID, Repro: st(dupDiff)},
		cbomKnown{ID: "ECBOM1-UNSIZED-RSA-SCORED-BELOW-1BIT", Class: "HARDENING", Issue: 5676, Prefix: "C8/non-monotone-unsized",
			Repro: func() string { return monotone("RSA", true, []int{0, 1}) }}, // gated by size <= 0 in monotone
	)
}

// slugCollision: the asset's ref is its own algorithm slug, and that slug's
// component carries the name of the FIRST asset with the slug, which declared a
// different algorithm (#5675: merged by slug, first wins). Any other wrong ref
// or name is not this finding.
func slugCollision(c fzCause) bool {
	if c.Ref != coerce(algoRef(c.Asset)) {
		return false
	}
	f, ok := firstBySlug(c.Inv, c.Ref)
	return ok && coerce(f.Algorithm) != coerce(c.Asset.Algorithm) && c.Comp.Name == coerce(f.Algorithm)
}

// sigSlugCollision is slugCollision for a certificate's signature algorithm:
// the ref is the certificate's own sigalg slug, and that component carries the
// name of the FIRST certificate with the slug, which declared another name.
func sigSlugCollision(c fzCause) bool {
	ci := c.Asset.Certificate
	if ci == nil || c.N != 1 || c.Ref != coerce(sigAlgoRef(ci.SignatureAlgorithm)) {
		return false
	}
	for _, a := range c.Inv.Assets {
		if a.Certificate == nil || a.Certificate.SignatureAlgorithm == "" || coerce(sigAlgoRef(a.Certificate.SignatureAlgorithm)) != c.Ref {
			continue
		}
		first := coerce(a.Certificate.SignatureAlgorithm)
		return first != coerce(ci.SignatureAlgorithm) && c.Comp.Name == first
	}
	return false
}

// firstWins: the rejected value is exactly what the FIRST asset with the
// component's slug renders for that attribute (#5675). For asset-level checks
// the component must also be the asset's own slug.
func firstWins(attr func(Asset) string) func(c fzCause) bool {
	return func(c fzCause) bool {
		if c.Asset.ID != "" || c.Asset.Algorithm != "" {
			if c.Ref != coerce(algoRef(c.Asset)) {
				return false
			}
		}
		f, ok := firstBySlug(c.Inv, c.Ref)
		return ok && c.Got == coerce(attr(f))
	}
}

// dupInputID: the duplicated bom-ref is an asset ref that the INPUT carries
// that many times (#5676: IDs are not de-duplicated). A duplicate the generator
// makes up from unique IDs is not this finding.
func dupInputID(c fzCause) bool {
	return c.N > 1 && inputsWithRef(c.Inv, c.Ref) == c.N
}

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
