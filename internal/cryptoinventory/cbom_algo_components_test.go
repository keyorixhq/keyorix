package cryptoinventory

import (
	"encoding/json"
	"testing"
)

// Regression tests for #5675 (an algorithm component describes only the first
// asset that shares its name slug) and #5676 (CBOM hardening). They assert the
// effect on the rendered document: the component an asset's reference resolves
// to must describe THAT asset.

type rcAlg struct {
	Primitive string   `json:"primitive"`
	ParamSet  string   `json:"parameterSetIdentifier"`
	Curve     string   `json:"curve"`
	Funcs     []string `json:"cryptoFunctions"`
}

type rcCrypto struct {
	Alg     *rcAlg `json:"algorithmProperties"`
	Related *struct {
		AlgorithmRef string `json:"algorithmRef"`
	} `json:"relatedCryptoMaterialProperties"`
	Cert *struct {
		SigRef string `json:"signatureAlgorithmRef"`
	} `json:"certificateProperties"`
}

func renderDoc(t *testing.T, inv Inventory) (map[string]fzComp, []fzComp) {
	t.Helper()
	raw, err := inv.CBOM(CBOMOptions{SerialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", Timestamp: fzNow})
	if err != nil {
		t.Fatalf("CBOM: %v", err)
	}
	var doc fzDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	by := map[string]fzComp{}
	for _, c := range doc.Components {
		if _, dup := by[c.BomRef]; dup {
			t.Fatalf("duplicate bom-ref %q", c.BomRef)
		}
		by[c.BomRef] = c
	}
	return by, doc.Components
}

func cryptoOf(t *testing.T, c fzComp) rcCrypto {
	t.Helper()
	var cp rcCrypto
	if err := json.Unmarshal(c.Crypto, &cp); err != nil {
		t.Fatal(err)
	}
	return cp
}

// algOf resolves the algorithm component asset a's reference points at.
func algOf(t *testing.T, by map[string]fzComp, a Asset) (fzComp, rcAlg) {
	t.Helper()
	ac, ok := by[assetRef(a.ID)]
	if !ok {
		t.Fatalf("asset %s not rendered", a.ID)
	}
	ref := cryptoOf(t, ac).Related.AlgorithmRef
	c, ok := by[ref]
	if !ok {
		t.Fatalf("asset %s: algorithmRef %q does not resolve", a.ID, ref)
	}
	return c, *cryptoOf(t, c).Alg
}

func TestCBOMAlgorithmComponentDescribesItsOwnAsset(t *testing.T) {
	type tc struct {
		name  string
		inv   Inventory
		check func(t *testing.T, by map[string]fzComp, inv Inventory)
	}
	perAsset := func(t *testing.T, by map[string]fzComp, inv Inventory) {
		for _, a := range inv.Assets {
			c, alg := algOf(t, by, a)
			if c.Name != a.Algorithm {
				t.Errorf("asset %s declares %q, its component is %q", a.ID, a.Algorithm, c.Name)
			}
			if want := fzPrim(a); alg.Primitive != want {
				t.Errorf("asset %s: primitive %q, component says %q", a.ID, want, alg.Primitive)
			}
			if want := fzParamSet(a); alg.ParamSet != want {
				t.Errorf("asset %s: parameter set %q, component says %q", a.ID, want, alg.ParamSet)
			}
		}
	}
	hsm := fzBuild(Inputs{EncryptionEnabled: true, KeyProvider: "hsm-xyz", KeyProviderRef: "r",
		Backup: &BackupInput{EncryptionEnabled: true, ShamirShareFiles: 2}}, DefaultPolicy(), fzNow)
	cases := []tc{
		{"unknown algorithm name, different primitives (#5675 example)", hsm, perAsset},
		{"same slug, different names", fzTwo("AES-256-GCM", "aes 256 gcm", 256, 256, false), perAsset},
		{"same name, different sizes", fzTwo("RSA", "RSA", 2048, 4096, true), perAsset},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			by, _ := renderDoc(t, c.inv)
			c.check(t, by, c.inv)
		})
	}
	t.Run("hsm example really shares a slug on the old key", func(t *testing.T) {
		seen := map[string]bool{}
		shared := false
		for _, a := range hsm.Assets {
			if seen[algoRef(a)] {
				shared = true
			}
			seen[algoRef(a)] = true
		}
		if !shared {
			t.Fatal("fixture no longer has two assets with one algorithm slug: it proves nothing")
		}
	})
}

func TestCBOMSignatureAlgorithmComponentDescribesItsOwnName(t *testing.T) {
	inv := fzCerts("SHA256-RSA", "sha256 rsa")
	by, _ := renderDoc(t, inv)
	for _, a := range inv.Assets {
		ref := cryptoOf(t, by[assetRef(a.ID)]).Cert.SigRef
		if got := by[ref].Name; got != a.Certificate.SignatureAlgorithm {
			t.Errorf("asset %s signed with %q, sigalg component is %q", a.ID, a.Certificate.SignatureAlgorithm, got)
		}
	}
}

func TestCBOMAlgorithmRefsStableAndOrderIndependent(t *testing.T) {
	// The common single-variant case keeps the plain slug refs.
	by, _ := renderDoc(t, cleanState())
	for _, ref := range []string{"keyorix:algo:aes-256-gcm", "keyorix:algo:rsa"} {
		if _, ok := by[ref]; !ok {
			t.Errorf("common-case ref %q vanished", ref)
		}
	}
	// Two variants of one slug: output must not depend on asset order.
	inv := fzTwo("RSA", "RSA", 2048, 4096, true)
	rev := inv
	rev.Assets = []Asset{inv.Assets[1], inv.Assets[0]}
	a, _ := inv.CBOM(CBOMOptions{SerialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", Timestamp: fzNow})
	b, _ := rev.CBOM(CBOMOptions{SerialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", Timestamp: fzNow})
	ca, _ := canonical(a)
	cb, _ := canonical(b)
	if ca != cb {
		t.Error("algorithm component refs depend on asset order")
	}
	// A variant suffix must not collide with an algorithm whose natural slug it is.
	in3 := fzTwo("RSA", "RSA", 2048, 4096, true)
	extra := in3.Assets[0]
	extra.ID, extra.Algorithm, extra.KeySizeBits = "a2", "rsa-2", 1024
	in3.Assets = append(in3.Assets, extra)
	renderDoc(t, in3) // fails on a duplicate bom-ref
}

// The states of the five fuzz Known entries closed by #5675 (their reproducers
// moved here when the entries were deleted): the oracle must now stay silent.
func TestCBOMFormerKnown5675StatesPassTheOracle(t *testing.T) {
	states := map[string]Inventory{
		"slug-collision":   fzTwo("AES-256-GCM", "aes 256 gcm", 256, 256, false),
		"sigalg-collision": fzCerts("SHA256-RSA", "sha256 rsa"),
		"merge-order":      fzTwo("RSA", "RSA", 2048, 4096, true),
		"unknown-primitive": fzBuild(Inputs{EncryptionEnabled: true, KeyProvider: "hsm-xyz", KeyProviderRef: "r",
			Backup: &BackupInput{EncryptionEnabled: true, ShamirShareFiles: 2}}, DefaultPolicy(), fzNow),
	}
	for name, inv := range states {
		if got := evaluate(inv); got != "" {
			t.Errorf("%s: %s", name, got)
		}
	}
}
