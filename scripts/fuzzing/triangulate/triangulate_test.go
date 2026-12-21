package triangulate

import (
	"slices"
	"testing"
)

// The lint is red on each of the three ways the allow-list can rot, green on
// a matching list.
func TestLint(t *testing.T) {
	dis := []Disagreement{{ID: "a"}, {ID: "b"}}
	good := map[string]Allow{"a": {ID: "a"}, "b": {ID: "b"}}
	if u, s := Lint(dis, good); len(u)+len(s) != 0 {
		t.Fatalf("matching list is not clean: %v %v", u, s)
	}
	if u, _ := Lint(dis, map[string]Allow{"a": {ID: "a"}}); !slices.Equal(u, []string{"b"}) {
		t.Errorf("a disagreement with no row was not reported: %v", u)
	}
	if _, s := Lint(dis[:1], good); !slices.Equal(s, []string{"b"}) {
		t.Errorf("a row with no disagreement was not reported: %v", s)
	}
	if u, _ := Lint(append(dis, Disagreement{ID: "a"}), good); len(u) != 1 {
		t.Errorf("a duplicate disagreement id was not reported: %v", u)
	}
}

func TestLoadAllowRejectsBadRows(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := writeFile(dir+"/"+name, body); err != nil {
			t.Fatal(err)
		}
	}
	write("ok.tsv", "x\tUNCLEAR\twhy\n")
	if _, err := LoadAllow(dir); err != nil {
		t.Fatalf("good row refused: %v", err)
	}
	write("bad.tsv", "y\tNOPE\twhy\n")
	if _, err := LoadAllow(dir); err == nil {
		t.Fatal("unknown class accepted")
	}
	write("bad.tsv", "y\tUNCLEAR\t\n")
	if _, err := LoadAllow(dir); err == nil {
		t.Fatal("empty reason accepted")
	}
}
