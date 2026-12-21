package vaultdiff

import (
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/migrate/internal/healthscan"
)

func TestDecode_EveryInputIsAValidSet(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 2000; i++ {
		b := make([]byte, rng.Intn(80))
		rng.Read(b)
		recs := Decode(b)
		if len(recs) > MaxRecs {
			t.Fatalf("%d records", len(recs))
		}
		for _, p := range Policies(recs) {
			if len(p.Stanzas) == 0 || p.Name == "" {
				t.Fatalf("empty policy %+v", p)
			}
			for _, s := range p.Stanzas {
				if s.Path == "" || len(s.Caps) == 0 {
					t.Fatalf("bad stanza %+v", s)
				}
			}
		}
	}
	if got := Decode([]byte{1, 2, 3}); len(got) != 0 {
		t.Fatalf("partial record decoded: %v", got)
	}
}

func TestEncodeDecode_RoundTrip(t *testing.T) {
	in := []Rec{{Shape: ShapePlusName, Mount: 1, Project: 2, Env: 1, Name: 2, Caps: 0x41}, {NewPolicy: true, Shape: ShapeTemplated, Caps: 3}}
	if got := Decode(Encode(in)); !slices.Equal(got, in) {
		t.Fatalf("round trip: %v != %v", got, in)
	}
}

// Every path form the task names must be reachable: exact, `*` suffix, `+`, templated, deny,
// overlapping (two stanzas matching one probe), from the byte decoder alone.
func TestGenerator_CoversEveryStanzaForm(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	forms := map[string]bool{}
	for i := 0; i < 3000; i++ {
		b := make([]byte, 7*MaxRecs)
		rng.Read(b)
		ps := GenPolicies(b)
		for _, p := range ps {
			for _, s := range p.Stanzas {
				switch {
				case strings.Contains(s.Path, "{{"):
					forms["templated"] = true
				case strings.Contains(s.Path, "+"):
					forms["plus"] = true
				case strings.HasSuffix(s.Path, "/*"):
					forms["glob"] = true
				case strings.HasSuffix(s.Path, "*"):
					forms["partial-glob"] = true
				default:
					forms["exact"] = true
				}
				if slices.Contains(s.Caps, "deny") {
					forms["deny"] = true
				}
			}
		}
	}
	for _, f := range []string{"exact", "glob", "partial-glob", "plus", "templated", "deny"} {
		if !forms[f] {
			t.Errorf("form %q never generated", f)
		}
	}
}

// The rendered HCL must survive the production parser: the differential feeds accessplan the
// parsed form, so a renderer the parser cannot read would make the whole run vacuous.
func TestPolicyHCL_ParsesWithProductionParser(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	for i := 0; i < 500; i++ {
		b := make([]byte, 7*MaxRecs)
		rng.Read(b)
		for _, p := range GenPolicies(b) {
			blocks := healthscan.ParsePolicyHCL(p.HCL())
			if len(blocks) != len(p.Stanzas) {
				t.Fatalf("parsed %d blocks from %d stanzas:\n%s", len(blocks), len(p.Stanzas), p.HCL())
			}
			for j, s := range p.Stanzas {
				if blocks[j].Path != s.Path {
					t.Fatalf("path %q parsed as %q", s.Path, blocks[j].Path)
				}
				want := s.Caps
				if slices.Contains(want, "deny") {
					want = []string{"deny"} // the parser collapses a deny stanza, as Vault does.
				}
				if !slices.Equal(blocks[j].Capabilities, want) {
					t.Fatalf("caps %v parsed as %v", s.Caps, blocks[j].Capabilities)
				}
			}
		}
	}
}

func TestQueries_BoundaryPaths(t *testing.T) {
	ps := []Policy{{Name: "p0", Stanzas: []Stanza{
		{Path: "secret/data/team-a/prod/db", Caps: []string{"read"}},
		{Path: "secret/data/team-a/+/api", Caps: []string{"deny"}},
		{Path: "kv1/team-b/prod/d*", Caps: []string{"read"}},
		{Path: "secret/data/team-a/" + templateSeg + "/*", Caps: []string{"read"}},
	}}}
	q := Queries(ps)
	for _, want := range []string{
		"secret/data/team-a/prod/db",   // the exact path
		"secret/data/team-a/prod/db/x", // below an exact path
		"secret/data/team-a/prod/dbx",  // continues the last segment
		"secret/data/team-a/prod",      // one level above
		"secret/data/team-a/dev/api",   // `+` filled with another name
		"secret/data/team-a/prod/api",  // `+` filled
		"kv1/team-b/prod/d",            // the glob's literal head
		"kv1/team-b/prod/dx",           // inside the glob
		"kv1/team-b/prod/db2",          // sibling name
	} {
		if !slices.Contains(q, want) {
			t.Errorf("probe %q missing from %v", want, q)
		}
	}
	for _, p := range q {
		if strings.Contains(p, "{{") || strings.Contains(p, "*") || strings.Contains(p, "+") {
			t.Errorf("probe %q is not a concrete path", p)
		}
	}
	if !slices.IsSorted(q) || len(slices.Compact(slices.Clone(q))) != len(q) {
		t.Error("probes are not sorted and unique")
	}
}

func TestQueries_CapKeepsEveryMount(t *testing.T) {
	var recs []Rec
	for m := 0; m < len(Mounts); m++ {
		for _, sh := range []Shape{ShapeExact, ShapePlusPlus, ShapePartialGlob} {
			recs = append(recs, Rec{Shape: sh, Mount: byte(m), Project: byte(m), Env: byte(m), Name: byte(m)})
		}
	}
	q := Queries(Policies(recs))
	if len(q) > MaxQueries {
		t.Fatalf("%d > MaxQueries", len(q))
	}
	for _, m := range Mounts {
		if !slices.ContainsFunc(q, func(s string) bool { return strings.HasPrefix(s, m+"/") }) {
			t.Errorf("no probe under mount %s after capping", m)
		}
	}
}
