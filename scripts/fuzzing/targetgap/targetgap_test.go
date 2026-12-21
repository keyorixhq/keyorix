package targetgap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const repoRoot = "../../.."

// TestEveryFuzzFunctionIsInTheTargetList fails when a Fuzz function exists in
// the tree (any module, any build constraint that linux/amd64 can satisfy)
// and is neither declared in scripts/fuzzing/targets.d nor allow-listed with a
// reason, when a tagged target's `# fuzz-tags:` line disagrees with the tags
// its file needs, or when the list or allowlist names a function that is gone.
//
// Does NOT verify: that the package compiles under the tags, that the rig
// passes the tags, Fuzz functions in files excluded on linux/amd64.
func TestEveryFuzzFunctionIsInTheTargetList(t *testing.T) {
	tree, err := Scan(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	list, err := ReadList(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	allow, err := ReadAllow("allowlist.d")
	if err != nil {
		t.Fatal(err)
	}
	if len(tree) < 400 {
		t.Fatalf("scan found only %d Fuzz functions: the walker is broken, not the list", len(tree))
	}
	for _, p := range Check(tree, list, allow) {
		t.Error(p)
	}
}

// TestCheckCatchesEachDefect is the red proof on synthetic data: every defect
// class makes Check non-empty, and the clean case is empty.
func TestCheckCatchesEachDefect(t *testing.T) {
	tree := []Target{
		{Dir: "a", Name: "FuzzA", Variants: []string{""}, Files: []string{"a/x_test.go"}},
		{Dir: "b", Name: "FuzzB", Variants: []string{"tagx"}, Files: []string{"b/x_test.go"}},
	}
	list := []Listed{{Dir: "a", Name: "FuzzA"}, {Dir: "b", Name: "FuzzB", Tags: "tagx"}}
	if p := Check(tree, list, nil); len(p) != 0 {
		t.Fatalf("clean case reported %v", p)
	}
	cases := map[string]struct {
		list  []Listed
		allow []Allow
		want  string
	}{
		"missing":    {list[1:], nil, "MISSING a|FuzzA"},
		"tags":       {[]Listed{list[0], {Dir: "b", Name: "FuzzB"}}, nil, "TAGS b|FuzzB"},
		"stale":      {append([]Listed{{Dir: "c", Name: "FuzzC"}}, list...), nil, "STALE list row c|FuzzC"},
		"allowstale": {list, []Allow{{Key: "z|FuzzZ", Reason: "gone for good"}}, "STALE allowlist entry"},
		"allowdupe":  {list, []Allow{{Key: "a|FuzzA", Reason: "also listed oops"}}, "remove its file from allowlist"},
	}
	for name, c := range cases {
		p := strings.Join(Check(tree, c.list, c.allow), "\n")
		if !strings.Contains(p, c.want) {
			t.Errorf("%s: want %q in %q", name, c.want, p)
		}
	}
	if p := Check(tree, list[1:], []Allow{{Key: "a|FuzzA", Reason: "documented reason"}}); len(p) != 0 {
		t.Errorf("allow-listed entry still reported: %v", p)
	}
}

func TestAllowlistNeedsReason(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, allowFileName("x|FuzzX"))
	for _, bad := range []string{"x|FuzzX\n", "x|FuzzX\t\n", "x|FuzzX\tshort\n"} {
		if err := os.WriteFile(p, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadAllow(d); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// TestAllowlistLayout pins the one-file-per-entry contract: a well-formed
// entry loads, a file whose name does not match its key, or one holding two
// rows, is refused, and a README next to the entries is ignored.
func TestAllowlistLayout(t *testing.T) {
	const row = "x/y|FuzzX\tneeds the patched toolchain overlay\n"
	write := func(d, name, body string) {
		if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ok := t.TempDir()
	write(ok, "x__y__FuzzX.tsv", row)
	write(ok, "README.md", "not an entry\n")
	got, err := ReadAllow(ok)
	if err != nil || len(got) != 1 || got[0].Key != "x/y|FuzzX" {
		t.Fatalf("well-formed entry: got %v, err %v", got, err)
	}
	misnamed := t.TempDir()
	write(misnamed, "other.tsv", row)
	if _, err := ReadAllow(misnamed); err == nil {
		t.Error("accepted a file whose name does not match its key")
	}
	two := t.TempDir()
	write(two, "x__y__FuzzX.tsv", row+"x/y|FuzzZ\tneeds the patched toolchain overlay\n")
	if _, err := ReadAllow(two); err == nil {
		t.Error("accepted two entries in one file")
	}
}

func TestMinimalTagSet(t *testing.T) {
	tmp := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module x\n")
	for name, body := range map[string]string{
		"plain_test.go":     "package p\nimport \"testing\"\nfunc FuzzPlain(f *testing.F) {}\n",
		"neg_test.go":       "//go:build !noaws\n\npackage p\nimport \"testing\"\nfunc FuzzNeg(f *testing.F) {}\n",
		"pos_test.go":       "//go:build taintoverlay\n\npackage p\nimport \"testing\"\nfunc FuzzPos(f *testing.F) {}\n",
		"win_test.go":       "//go:build windows\n\npackage p\nimport \"testing\"\nfunc FuzzWin(f *testing.F) {}\n",
		"x_windows_test.go": "package p\nimport \"testing\"\nfunc FuzzWinName(f *testing.F) {}\n",
		"lower_test.go":     "package p\nimport \"testing\"\nfunc Fuzzy(f *testing.F) {}\n",
	} {
		write(name, body)
	}
	tree, err := Scan(tmp)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, tg := range tree {
		got[tg.Name] = tg.Tags() + "/" + strings.Join(tg.Variants, ";") + map[bool]string{true: "none"}[len(tg.Variants) == 0]
	}
	want := map[string]string{"FuzzPlain": "/", "FuzzNeg": "/", "FuzzPos": "taintoverlay/taintoverlay", "FuzzWin": "/none", "FuzzWinName": "/none"}
	if _, ok := got["Fuzzy"]; ok {
		t.Error("Fuzzy (lowercase continuation) is not a fuzz target")
	}
	for n, w := range want {
		if g, ok := got[n]; !ok || g != w {
			t.Errorf("%s: got %q want %q", n, g, w)
		}
	}
}
