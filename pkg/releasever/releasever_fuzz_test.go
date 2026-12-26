package releasever

import "testing"

// FuzzParse checks the parser never panics and that anything it accepts is a stable,
// totally ordered version: String() reparses to an equal version, and Compare is
// reflexive and antisymmetric against a fixed set of reference versions.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"1.2.3", "v1.3.0-rc.1", "1.0.0-alpha.beta+exp.sha.5114f85", "0.0.0", "1.0.0-0",
		"01.0.0", "1.0.0-", "1.0.0-rc..1", "18446744073709551616.0.0", "1.0.0-ü", "",
	} {
		f.Add(s)
	}
	refs := []Version{}
	for _, s := range []string{"0.0.0", "1.0.0-rc.1", "1.0.0", "1.3.0-rc.1", "1.3.0", "99.0.0"} {
		v, err := Parse(s)
		if err != nil {
			f.Fatalf("reference %q: %v", s, err)
		}
		refs = append(refs, v)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, err := Parse(s)
		if err != nil {
			return
		}
		back, err := Parse(v.String())
		if err != nil {
			t.Fatalf("Parse(%q).String() = %q does not reparse: %v", s, v.String(), err)
		}
		if Compare(v, back) != 0 {
			t.Fatalf("Parse(%q) and its String() round trip compare unequal", s)
		}
		if Compare(v, v) != 0 {
			t.Fatalf("Compare(%q, itself) != 0", s)
		}
		for _, r := range refs {
			if Compare(v, r) != -Compare(r, v) {
				t.Fatalf("Compare is not antisymmetric for %q vs %q", s, r.String())
			}
		}
	})
}
