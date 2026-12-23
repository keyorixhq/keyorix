package cryptoinventory

import (
	"strings"
	"testing"
)

// Regression tests for #5676 (CBOM hardening), asserted on the rendered document.

func TestCBOMRejectsDuplicateAssetRefs(t *testing.T) { // #5676 (a)
	inv := fzTwo("AES", "AES", 256, 256, false)
	inv.Assets[1].ID = inv.Assets[0].ID
	inv.Assets[1].Name = "different"
	if _, err := inv.CBOM(CBOMOptions{}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("want a duplicate-asset-id error, got %v", err)
	}
	inv.Assets[1].ID = "unique"
	if _, err := inv.CBOM(CBOMOptions{}); err != nil {
		t.Fatalf("unique IDs must render: %v", err)
	}
}

func TestCBOMPrimitiveIsMappedToTheSchemaEnum(t *testing.T) { // #5676 (b)
	inv := fzTwo("X", "Y", 256, 256, false)
	inv.Assets[0].Primitive = "bogus"
	inv.Assets[1].Primitive = "kem"
	if got := evaluate(inv); got != "" {
		t.Fatalf("oracle: %s", got)
	}
	by, _ := renderDoc(t, inv)
	if _, alg := algOf(t, by, inv.Assets[0]); alg.Primitive != "unknown" {
		t.Errorf("unrecognised primitive rendered as %q, want unknown", alg.Primitive)
	}
	if _, alg := algOf(t, by, inv.Assets[1]); alg.Primitive != "kem" {
		t.Errorf("valid primitive rendered as %q", alg.Primitive)
	}
}

func TestRiskUnsizedAsymmetricKeyNotLessConservativeThanSmallest(t *testing.T) { // #5676 (c)
	p := DefaultPolicy()
	score := func(size int) int {
		a := Asset{ID: "k", Class: ClassKEK, Primitive: "pke", Algorithm: "RSA", KeySizeBits: size, Asymmetric: true}
		return p.Assess(a, fzNow).Score
	}
	if score(0) < score(1) {
		t.Errorf("unsized RSA scores %d, below a 1-bit key at %d", score(0), score(1))
	}
	if got := monotone("RSA", true, []int{0, 1, 1024, 2048}); got != "" {
		t.Errorf("monotone: %s", got)
	}
}

// Build must hand CBOM unique asset IDs even when the configuration repeats a
// name (two TLS entries called "http"): otherwise the export would now fail on
// a config that used to export (a schema-invalid document).
func TestBuildMakesAssetIDsUniqueAndWarns(t *testing.T) {
	in := Inputs{TLS: []TLSInput{{Name: "http", AutoCert: true}, {Name: "http", AutoCert: true}, {Name: "http.2", AutoCert: true}}}
	inv := Build(in, DefaultPolicy(), fzNow)
	seen := map[string]bool{}
	for _, a := range inv.Assets {
		if seen[a.ID] {
			t.Errorf("duplicate asset ID %q", a.ID)
		}
		seen[a.ID] = true
	}
	if len(inv.Assets) < 3 {
		t.Fatalf("assets dropped: %d", len(inv.Assets))
	}
	warned := false
	for _, w := range inv.Warnings {
		warned = warned || strings.Contains(w, "duplicate asset id")
	}
	if !warned {
		t.Errorf("no warning about the renamed asset: %v", inv.Warnings)
	}
	if got := evaluate(inv); got != "" {
		t.Errorf("oracle: %s", got)
	}
	if _, err := inv.CBOM(CBOMOptions{}); err != nil {
		t.Errorf("CBOM: %v", err)
	}
}
