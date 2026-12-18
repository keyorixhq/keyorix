package cryptoinventory

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Planted defects of the classes a Known entry covers, but NOT of the triaged
// cause, run WITH the Known entries on: the oracle must still fire. Without
// this a Known entry can switch a whole oracle off and every other self-test
// stays green.

func TestFuzzCBOMOutput_KnownEntriesDoNotMaskOtherCauses(t *testing.T) {
	if len(cbomKnowns) == 0 {
		t.Log("no Known entries are open: the cases below check the oracles on their own")
	}
	rep := func(old, new string) func(Inventory, CBOMOptions) ([]byte, error) {
		return post(func(b []byte) []byte {
			if !bytes.Contains(b, []byte(old)) {
				t.Fatalf("planted-defect fixture lost its anchor %q", old)
			}
			return bytes.Replace(b, []byte(old), []byte(new), 1)
		})
	}
	// emitTwice renders the document and then repeats the first asset component
	// in it; notes != "" makes the copy differ from the original so the schema's
	// uniqueItems does not see it. (Done on the rendered JSON: CBOM itself
	// refuses duplicate asset IDs, #5676.)
	emitTwice := func(notes string) func(Inventory, CBOMOptions) ([]byte, error) {
		return func(inv Inventory, o CBOMOptions) ([]byte, error) {
			b, err := inv.CBOM(o)
			if err != nil {
				return b, err
			}
			var doc map[string]json.RawMessage
			var comps []json.RawMessage
			if json.Unmarshal(b, &doc) != nil || json.Unmarshal(doc["components"], &comps) != nil || len(comps) == 0 {
				t.Fatal("emitTwice: cannot decode the rendered document")
			}
			cp := comps[0]
			if notes != "" {
				var m map[string]any
				_ = json.Unmarshal(cp, &m)
				m["description"] = notes
				cp, _ = json.Marshal(m)
			}
			doc["components"], _ = json.Marshal(append(comps, cp))
			return json.MarshalIndent(doc, "", "  ")
		}
	}
	cases := []struct {
		name, want string
		gen        func(Inventory, CBOMOptions) ([]byte, error)
		state      func() Inventory
	}{
		{"C5 algorithmRef swapped to another algorithm", "C5/algorithm-ref-resolves-to-other-algorithm",
			rep(`"algorithmRef": "keyorix:algo:aes-256-gcm"`, `"algorithmRef": "keyorix:algo:rsa"`), cleanState},
		{"C5 algorithm primitive altered", "C5/algorithm-primitive-of-other-asset",
			rep(`"primitive": "ae"`, `"primitive": "mac"`), cleanState},
		{"C5 algorithm parameter set altered", "C5/algorithm-parameterset-of-other-asset",
			rep(`"parameterSetIdentifier": "256"`, `"parameterSetIdentifier": "128"`), cleanState},
		{"C4 unique asset emitted twice", "C4/asset-duplicated-2", emitTwice("copy"), cleanState},
		{"C2 unique asset emitted twice, identical", "C2/schema-duplicate-components", emitTwice(""), cleanState},
		{"C5 signatureAlgorithmRef swapped to another algorithm", "C5/sigalg-ref-resolves-to-other-algorithm",
			rep(`"signatureAlgorithmRef": "keyorix:sigalg:sha256-rsa"`, `"signatureAlgorithmRef": "keyorix:sigalg:ecdsa-sha256"`),
			func() Inventory { return fzCerts("SHA256-RSA", "ECDSA-SHA256") }},
		{"C2 other schema violation", "C2/schema: /components/",
			rep(`"assetType": "algorithm"`, `"assetType": "banana"`), cleanState},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			withGen(t, c.gen)
			if got := evaluate(c.state()); !strings.HasPrefix(got, c.want) {
				t.Fatalf("oracle masked by a Known entry: want prefix %q, got %q", c.want, got)
			}
		})
	}
}

// fzCerts is two RSA certificate assets signed with sig0 and sig1.
func fzCerts(sig0, sig1 string) Inventory {
	inv := fzTwo("RSA", "RSA", 2048, 2048, true)
	for i, sig := range []string{sig0, sig1} {
		a := &inv.Assets[i]
		a.Class = ClassTLSCertificate
		a.Certificate = &CertInfo{SubjectName: "s", IssuerName: "i", KeyAlgorithm: a.Algorithm, KeySizeBits: a.KeySizeBits,
			SignatureAlgorithm: sig, NotBefore: fzNow.Add(-time.Hour), NotAfter: fzNow.Add(time.Hour)}
		a.Risk = inv.Policy.Assess(*a, fzNow)
	}
	return inv
}
