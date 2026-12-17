package cryptoinventory

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"
	"testing"
	"time"
)

// Planted defects for FuzzCBOMOutput's oracles: each broken generator (a
// wrapper around the real one, never a change to production code) must be
// caught by the oracle named. The control (the real generator) must be silent
// on the same states. Without this a green fuzz run proves nothing.

func cleanState() Inventory {
	inv := fzTwo("AES-256-GCM", "RSA", 256, 2048, false)
	inv.Assets[1].Asymmetric = true
	inv.Assets[1].Risk = inv.Policy.Assess(inv.Assets[1], fzNow)
	return inv
}

func withGen(t *testing.T, g func(Inventory, CBOMOptions) ([]byte, error)) {
	saved := fzGen
	fzGen = g
	t.Cleanup(func() { fzGen = saved })
}

func post(f func([]byte) []byte) func(Inventory, CBOMOptions) ([]byte, error) {
	return func(inv Inventory, o CBOMOptions) ([]byte, error) {
		b, err := inv.CBOM(o)
		return f(b), err
	}
}

func TestFuzzCBOMOutput_ControlIsSilent(t *testing.T) {
	if v := evaluate(cleanState()); v != "" {
		t.Fatalf("control state flagged: %s", v)
	}
	if v := monotone("AES-256", false, []int{128, 192, 256, 512}); v != "" {
		t.Fatalf("control monotone flagged: %s", v)
	}
	if v := canaryCheck(t, &fzReader{}); v != "" {
		t.Fatalf("control canary flagged: %s", v)
	}
}

func TestFuzzCBOMOutput_OraclesDetectPlantedDefects(t *testing.T) {
	rep := func(old, new string) func([]byte) []byte {
		return func(b []byte) []byte {
			if !bytes.Contains(b, []byte(old)) {
				t.Fatalf("planted-defect fixture lost its anchor %q", old)
			}
			return bytes.Replace(b, []byte(old), []byte(new), 1)
		}
	}
	cases := []struct {
		name, want string
		gen        func([]byte) []byte
	}{
		{"C1 raw markup byte", "C1/raw-markup-byte", rep(`"Keyorix"`, `"<Keyorix"`)},
		{"C1 truncated JSON", "C1/json-invalid", func(b []byte) []byte { return b[:len(b)-2] }},
		{"C1 invalid UTF-8", "C1/utf8-invalid", rep(`"Keyorix"`, "\"Key\xffrix\"")},
		// "bomFormatX" is a different key; encoding/json's case-insensitive
		// matching would NOT save a rename of case only, so use a real rename.
		{"C2 required field renamed", "C2/required-field-missing", rep(`"bomFormat"`, `"bomFormatX"`)},
		{"C2 schema: unknown asset type", "C2/schema", rep(`"assetType": "algorithm"`, `"assetType": "banana"`)},
		{"C4 asset renamed in output", "C4/asset-name-altered", rep(`"name": "n0"`, `"name": "n0 "`)},
		{"C6 injected component key", "C6/inject-component-key", rep(`"type": "cryptographic-asset"`, `"type": "cryptographic-asset", "evil": "x"`)},
		{"C6 injected crypto key", "C6/inject-crypto-key", rep(`"assetType": "algorithm"`, `"assetType": "algorithm", "evil": 1`)},
		{"C6 injected property key", "C6/inject-property-key", rep(`"value": "kek"`, `"value": "kek", "evil": "x"`)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			withGen(t, post(c.gen))
			if got := evaluate(cleanState()); !strings.HasPrefix(got, c.want) {
				t.Fatalf("oracle did not fire: want prefix %q, got %q", c.want, got)
			}
		})
	}

	t.Run("C4 generator drops an asset", func(t *testing.T) {
		withGen(t, func(inv Inventory, o CBOMOptions) ([]byte, error) {
			inv.Assets = inv.Assets[:len(inv.Assets)-1]
			return inv.CBOM(o)
		})
		// the oracle compares against the state it was GIVEN
		got := checkOnly(t, cleanState())
		if !strings.HasPrefix(got, "C4/asset-dropped") {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("C3 non-deterministic generator", func(t *testing.T) {
		withGen(t, func(inv Inventory, o CBOMOptions) ([]byte, error) {
			o.Timestamp = fzNow.Add(time.Duration(rand.IntN(1000)+1) * time.Second)
			return inv.CBOM(o)
		})
		if got := evaluate(cleanState()); got != "C3/same-state-different-bytes" {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("C3 order-dependent generator", func(t *testing.T) {
		withGen(t, func(inv Inventory, o CBOMOptions) ([]byte, error) {
			if len(inv.Assets) > 0 {
				o.ServerVersion = inv.Assets[0].ID // output depends on input order
			}
			return inv.CBOM(o)
		})
		if got := evaluate(cleanState()); !strings.HasPrefix(got, "C3/order-dependent-after-harmonise") {
			t.Fatalf("got %q", got)
		}
	})
}

// checkOnly runs the document oracles on the (possibly broken) generator's output.
func checkOnly(t *testing.T, inv Inventory) string {
	raw, err := fzGen(inv, CBOMOptions{SerialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"})
	if err != nil {
		t.Fatal(err)
	}
	return checkDoc(inv, raw)
}

func TestFuzzCBOMOutput_C8DetectsNonMonotoneAssessment(t *testing.T) {
	saved := fzAssess
	t.Cleanup(func() { fzAssess = saved })
	// Planted: a 256-bit key scores worse than a 128-bit one.
	fzAssess = func(p Policy, a Asset, now time.Time) Risk {
		r := p.Assess(a, now)
		if a.KeySizeBits == 256 {
			r.Score = 90
		}
		return r
	}
	if got := monotone("AES-256", false, []int{128, 256}); !strings.HasPrefix(got, "C8/non-monotone-AES-256-128-256") {
		t.Fatalf("got %q", got)
	}
}

func TestFuzzCBOMOutput_C7DetectsSecretInOutput(t *testing.T) {
	saved := fzBuild
	t.Cleanup(func() { fzBuild = saved })
	// Planted: the inventory echoes the content of the key file it was told
	// about as a "note" (the defect the package header promises never happens).
	fzBuild = func(in Inputs, p Policy, now time.Time) Inventory {
		inv := Build(in, p, now)
		if len(in.TLS) > 0 && len(inv.Assets) > 0 {
			b, _ := os.ReadFile(in.TLS[0].KeyFile)
			inv.Assets[0].Notes = fmt.Sprintf("key: %s", b)
		}
		return inv
	}
	if got := canaryCheck(t, &fzReader{}); got != "C7/canary-in-cbom" {
		t.Fatalf("got %q", got)
	}
}
