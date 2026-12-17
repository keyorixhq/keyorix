package cryptoinventory

import (
	"bytes"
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
		t.Fatal("no Known entries loaded: this test would prove nothing")
	}
	rep := func(old, new string) func(Inventory, CBOMOptions) ([]byte, error) {
		return post(func(b []byte) []byte {
			if !bytes.Contains(b, []byte(old)) {
				t.Fatalf("planted-defect fixture lost its anchor %q", old)
			}
			return bytes.Replace(b, []byte(old), []byte(new), 1)
		})
	}
	// emitTwice renders asset 0 a second time; notes != "" makes the copy differ
	// from the original so the schema's uniqueItems does not see it.
	emitTwice := func(notes string) func(Inventory, CBOMOptions) ([]byte, error) {
		return func(inv Inventory, o CBOMOptions) ([]byte, error) {
			cp := inv.Assets[0]
			if notes != "" {
				cp.Notes = notes
			}
			inv.Assets = append(append([]Asset(nil), inv.Assets...), cp)
			return inv.CBOM(o)
		}
	}
	dupState := func() Inventory {
		inv := fzTwo("AES", "AES", 256, 256, false)
		inv.Assets[1].ID, inv.Assets[1].Name = inv.Assets[0].ID, inv.Assets[0].Name
		return inv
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
		{"C2 duplicate-ID state emitted three times", "C2/schema-duplicate-components", emitTwice(""), dupState},
		{"C5 signatureAlgorithmRef swapped to another algorithm", "C5/sigalg-ref-resolves-to-other-algorithm",
			rep(`"signatureAlgorithmRef": "keyorix:sigalg:sha256-rsa"`, `"signatureAlgorithmRef": "keyorix:sigalg:ecdsa-sha256"`),
			func() Inventory { return fzCerts("SHA256-RSA", "ECDSA-SHA256") }},
		{"C2 other schema violation in a duplicate-ID state", "C2/schema: /components/",
			rep(`"assetType": "algorithm"`, `"assetType": "banana"`), dupState},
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
