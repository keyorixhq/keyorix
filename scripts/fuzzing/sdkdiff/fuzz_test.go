package sdkdiff

import "testing"

// FuzzSequence mutates the sequence parameters (flow, scope, pool entries,
// which optional steps run). Every present leg runs the sequence in a fresh
// world and is compared with the raw leg; the raw leg alone always runs, the
// SDK legs run when their runtime and checkout are present.
func FuzzSequence(f *testing.F) {
	spec := loadSpec(f)
	raw, sdkLegs := allLegs(f)
	for flow := range flowsCount {
		f.Add([]byte{byte(flow), 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 0, 0})
		f.Add([]byte{byte(flow), 1, 1, 1, 1, 1, 2, 0, 0, 1, 0, 1, 1})
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		seq, err := Generate(spec, FromBytes(b))
		if err != nil {
			t.Fatalf("generator output does not match the OpenAPI document: %v", err)
		}
		o := differential(t, spec, seq, raw, sdkLegs)
		for _, fi := range o.Findings {
			if fi.Class != Artefact {
				t.Errorf("%s flow: %s", seq.Flow, fi)
			}
		}
	})
}
