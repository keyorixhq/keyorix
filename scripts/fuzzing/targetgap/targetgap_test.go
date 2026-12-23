package targetgap

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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

// TestTaggedTargetsReachTheStaleCheck fails when a targets.d entry carrying
// `# fuzz-tags:` would be reported as stale by the fuzz-targets CI job: either
// scripts/fuzzing/list-tagged-fuzz-targets.sh does not list the function when
// run on the real targets.d, or that job no longer feeds the script's output
// into its real-targets list. The job's untagged `go test -list` passes cannot
// see such a function (Scan derives its tags from the build constraint), so
// without both links the entry is flagged stale and the job fails.
//
// Does NOT verify: the rest of the job's comparison (untagged passes, missing
// direction), or that the rig passes the tags when it runs the target.
func TestTaggedTargetsReachTheStaleCheck(t *testing.T) {
	list, err := ReadList(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	var tagged []Listed
	for _, l := range list {
		if l.Tags != "" {
			tagged = append(tagged, l)
		}
	}
	if len(tagged) == 0 {
		t.Skip("no targets.d entry carries `# fuzz-tags:`: nothing tag-gated to check")
	}

	ci, err := os.ReadFile(filepath.Join(repoRoot, ".github/workflows/ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	job := string(ci)
	start := strings.Index(job, "\n  fuzz-targets:\n")
	if start < 0 {
		t.Fatal("ci.yml: no fuzz-targets job")
	}
	job = job[start+1:]
	if end := regexp.MustCompile(`\n  [A-Za-z0-9_-]+:\n`).FindStringIndex(job); end != nil {
		job = job[:end[0]]
	}
	for _, want := range []string{
		"scripts/fuzzing/list-tagged-fuzz-targets.sh | tee tagged-fuzz-list.txt",
		"extract_fuzz_targets < tagged-fuzz-list.txt",
	} {
		if !strings.Contains(job, want) {
			t.Errorf("ci.yml fuzz-targets job does not contain %q: its real-targets list is blind to the %d tag-gated targets.d entries", want, len(tagged))
		}
	}

	cmd := exec.Command("bash", filepath.Join(repoRoot, "scripts/fuzzing/list-tagged-fuzz-targets.sh"))
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("list-tagged-fuzz-targets.sh: %v\n%s", err, stderr.String())
	}
	// Same parse as the job's extract_fuzz_targets: names precede their
	// package's "ok <import path>" line.
	const modPrefix = "github.com/keyorixhq/keyorix/"
	seen := map[string]bool{}
	var names []string
	for line := range strings.Lines(string(out)) {
		f := strings.Fields(line)
		switch {
		case len(f) == 0, strings.HasPrefix(f[0], "#"):
		case f[0] == "?":
			names = nil
		case (f[0] == "ok" || f[0] == "FAIL") && len(f) > 1:
			for _, n := range names {
				seen[strings.TrimPrefix(f[1], modPrefix)+"|"+n] = true
			}
			names = nil
		default:
			names = append(names, f[0])
		}
	}
	for _, l := range tagged {
		if !seen[l.Dir+"|"+l.Name] {
			t.Errorf("%s (%s, -tags %s) is not in list-tagged-fuzz-targets.sh output: the fuzz-targets job would report it as stale", l.Dir+"|"+l.Name, l.File, l.Tags)
		}
	}
}
