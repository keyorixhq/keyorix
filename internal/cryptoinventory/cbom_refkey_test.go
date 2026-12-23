package cryptoinventory

import (
	"strings"
	"testing"
)

// Asset IDs become bom-refs, and JSON encoding turns every invalid UTF-8 byte
// into U+FFFD. Two IDs that differ only in such bytes must therefore count as
// duplicates before the document is rendered, not after.

func TestBuildMakesAssetIDsUniqueAfterJSONEncoding(t *testing.T) {
	in := Inputs{SAML: []SAMLInput{
		{Name: "idp\xff", MetadataErr: "read failed"},
		{Name: "idp\xfe", MetadataErr: "read failed"},
		{Name: "idp�", MetadataErr: "read failed"},
	}}
	inv := Build(in, DefaultPolicy(), fzNow)
	seen := map[string]bool{}
	for _, a := range inv.Assets {
		if k := coerce(a.ID); seen[k] {
			t.Errorf("asset ID %q collides after JSON encoding", a.ID)
		} else {
			seen[k] = true
		}
	}
	if len(inv.Assets) != 3 {
		t.Fatalf("want 3 assets, got %d", len(inv.Assets))
	}
	renamed := 0
	for _, w := range inv.Warnings {
		if strings.Contains(w, "duplicate asset id") {
			renamed++
		}
	}
	if renamed != 2 {
		t.Errorf("want 2 rename warnings, got %d: %v", renamed, inv.Warnings)
	}
	if got := evaluate(inv); got != "" {
		t.Errorf("oracle: %s", got)
	}
	if _, err := inv.CBOM(CBOMOptions{}); err != nil {
		t.Errorf("CBOM: %v", err)
	}
}

func TestCBOMRejectsRefsThatCollideAfterJSONEncoding(t *testing.T) {
	inv := fzTwo("AES", "AES", 256, 256, false)
	inv.Assets[0].ID = "saml.a\xff"
	inv.Assets[1].ID = "saml.a\xfe"
	if _, err := inv.CBOM(CBOMOptions{}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("want a duplicate-asset-id error, got %v", err)
	}
}
