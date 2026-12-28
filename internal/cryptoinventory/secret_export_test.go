package cryptoinventory

import (
	"strings"
	"testing"
	"time"
)

// TestBuild_SecretExportIsListedAsQuantumVulnerable pins ADR-143 D4a: the CLI's
// encrypted secret export (RSA-OAEP-256 key wrap) is in the inventory and the
// CBOM as classical public-key cryptography, open to harvest now, decrypt later.
func TestBuild_SecretExportIsListedAsQuantumVulnerable(t *testing.T) {
	now := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	inv := Build(Inputs{SecretExport: true}, DefaultPolicy(), now)
	var got *Asset
	for i := range inv.Assets {
		if inv.Assets[i].ID == "secret-export" {
			got = &inv.Assets[i]
		}
	}
	if got == nil {
		t.Fatalf("no secret-export asset in %+v", inv.Assets)
	}
	if got.Class != ClassExportEncryption || got.Algorithm != "RSA-OAEP-256" || !got.Asymmetric || got.PostQuantum {
		t.Errorf("secret-export = %+v, want an export-encryption RSA-OAEP-256 classical asymmetric asset", *got)
	}
	if !got.Risk.QuantumVulnerable || inv.Summary.QuantumVulnerable == 0 {
		t.Errorf("secret-export risk = %+v, want quantum-vulnerable", got.Risk)
	}
	for _, want := range []string{"harvest now, decrypt later", "keyorix-encrypted-export-v1"} {
		if !strings.Contains(got.Notes, want) {
			t.Errorf("notes %q do not mention %q", got.Notes, want)
		}
	}
	if relatedType(*got) != "public-key" {
		t.Errorf("CBOM related-crypto-material type = %q, want public-key", relatedType(*got))
	}
	raw, err := inv.CBOM(CBOMOptions{})
	if err != nil {
		t.Fatalf("CBOM: %v", err)
	}
	if !strings.Contains(string(raw), `"`+assetRef("secret-export")+`"`) {
		t.Error("the CBOM does not carry the secret-export component")
	}

	for _, a := range Build(Inputs{}, DefaultPolicy(), now).Assets {
		if a.ID == "secret-export" {
			t.Fatal("secret-export listed without SecretExport set")
		}
	}
}
