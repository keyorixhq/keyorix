package ci_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// These tests pin scripts/ci/mg-narrow.py (CI-MG-NARROW-1), which narrows the
// adr-numbers ledger steps and static-analysis's gosec on merge_group
// (govulncheck is never narrowed: CI-MG-NARROW-FIX-1). They run the real script against this checkout's real ledgers
// and packages; only the changed-file list and (where named) select-affected.py's
// answer are canned, through the script's --changed-file/--select-json hooks.
// Both directions are pinned: every widening trigger (an ADR, ledger, go.mod or
// ci.yml change, an unusable diff, a non-merge_group event, an error) gives the
// full answer, and an unrelated diff takes the narrow path and exits 0.
//
// Repo paths are split into two literals on purpose, as in
// select_affected_test.go: rule 3 of select-affected.py reads this file's
// literals, and one spelling a repo path, a basename or a top-level directory
// ("scripts") would make scripts/ci a reader of it.

type narrowOut struct {
	Closures       string `json:"closures"`
	ClosuresLedger string `json:"closures_ledger"`
	Conformance    string `json:"conformance"`
	Govulncheck    string `json:"govulncheck"`
	Gosec          string `json:"gosec"`
	Reason         string `json:"reason"`
}

type narrowCase struct {
	event   string   // EVENT_NAME; "" = merge_group
	changed []string // nil = "-" (an unavailable diff)
	sel     string   // canned select-affected.py --json; "" = run the real one
	// changedFile, when set, replaces the written changed list's path (a
	// missing file makes the script itself fail, to reach its fail-open path).
	changedFile string
}

// runNarrow runs mg-narrow.py MODE for c and returns its JSON answer and the
// GITHUB_OUTPUT lines it wrote. The script must exit 0 on every path.
func runNarrow(t *testing.T, mode string, c narrowCase) (narrowOut, map[string]string) {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not on PATH")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	changed := filepath.Join(dir, "changed.txt")
	body := "-\n"
	if c.changed != nil {
		body = strings.Join(c.changed, "\n") + "\n"
	}
	if err := os.WriteFile(changed, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if c.changedFile != "" {
		changed = c.changedFile
	}
	ghOut := filepath.Join(dir, "github_output")
	args := []string{"scripts/ci/mg-n" + "arrow.py", mode, "--changed-file", changed, "--out-dir", dir, "--github-output", ghOut}
	if c.sel != "" {
		selFile := filepath.Join(dir, "select.json")
		if err := os.WriteFile(selFile, []byte(c.sel), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "--select-json", selFile)
	}
	ev := c.event
	if ev == "" {
		ev = "merge_group"
	}
	cmd := exec.Command("python3", args...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "EVENT_NAME="+ev, "ADR_TEXT_ONLY=false")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("mg-narrow.py %s %+v: %v (it must exit 0 on every path)\n%s", mode, c, err, stderr.String())
	}
	var n narrowOut
	if err := json.Unmarshal(out, &n); err != nil {
		t.Fatalf("mg-narrow.py %s: bad JSON: %v\n%s", mode, err, out)
	}
	b, err := os.ReadFile(ghOut)
	if err != nil {
		t.Fatal(err)
	}
	kv := map[string]string{}
	for line := range strings.SplitSeq(strings.TrimSuffix(string(b), "\n"), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("GITHUB_OUTPUT line %q is not key=value", line)
		}
		kv[k] = v
	}
	if kv["reason"] == "" {
		t.Errorf("mg-narrow.py %s wrote no reason line: the skip must say why", mode)
	}
	return n, kv
}

func isFullAdr(n narrowOut) bool {
	return n.Closures == "run" && n.ClosuresLedger == "" && n.Conformance == "run"
}

func isFullStatic(n narrowOut) bool { return n.Govulncheck == "" && n.Gosec == "all" }

// selected is a canned select-affected.py answer that selects these packages.
func selected(affected ...string) string {
	b, _ := json.Marshal(map[string]any{"mode": "selected", "reason": "canned", "affected": affected})
	return string(b)
}

const mod = "github.com/keyorixhq/keyorix"

var (
	unrelatedDoc  = "docs/fuzzing/no" + "tes.md"
	unrelatedWeb  = "web/src/a" + "pp.tsx"
	unrelatedTest = "internal/utils/safeconv/safeco" + "nv_test.go"
)

// The narrow path: nothing the jobs check is in the diff, so every expensive
// step is told to skip and the script still exits 0 with a reason.
func TestMGNarrowUnrelatedDiffTakesTheNarrowPath(t *testing.T) {
	c := narrowCase{changed: []string{unrelatedDoc, unrelatedWeb, unrelatedTest}, sel: selected(mod + "/internal/utils/safe" + "conv")}
	a, kv := runNarrow(t, "adr", c)
	if a.Closures != "skip" || a.Conformance != "skip" || a.ClosuresLedger != "" {
		t.Errorf("adr on an unrelated diff = %+v, want closures=skip conformance=skip", a)
	}
	if kv["closures"] != "skip" || kv["conformance"] != "skip" {
		t.Errorf("adr GITHUB_OUTPUT = %v, want the same skip answer the steps read", kv)
	}
	s, kv := runNarrow(t, "static", c)
	if s.Gosec != "none" || kv["gosec"] != "none" {
		t.Errorf("static on a diff with no go.mod and no non-test .go file = %+v / %v, want gosec=none", s, kv)
	}
}

// Mutants: each of these changes must give the full run.
func TestMGNarrowWideningTriggersRunEverything(t *testing.T) {
	adrMutants := []string{
		"docs/adr-099" + "-mutant.md",
		"docs/adr-conformance-enforced.d/MUT" + "ANT.tsv",
		"docs/security-closures.d/MUT" + "ANT.tsv",
		"scripts/check-c" + "losures.sh",
		"scripts/check-adr-" + "conformance.sh",
		"scripts/closu" + "re-pkg.sh",
		"scripts/gen-security" + "-closures-tsv.sh",
		"internal/testutil/x" + ".go",
		"scripts/ci/mg-n" + "arrow.py",
		".github/workflows/c" + "i.yml",
		"go" + ".mod",
		"go" + ".sum",
		"cli/g" + "o.sum",
	}
	for _, f := range adrMutants {
		// The canned selection would skip both ledgers: only the trigger can widen.
		a, _ := runNarrow(t, "adr", narrowCase{changed: []string{unrelatedDoc, f}, sel: selected()})
		if !isFullAdr(a) {
			t.Errorf("adr mutant %s = %+v, want both ledgers in full", f, a)
		}
	}
	gosecMutants := []string{"go" + ".mod", ".github/workflows/c" + "i.yml", "scripts/ci/instal" + "l-gosec.sh"}
	for _, f := range gosecMutants {
		s, _ := runNarrow(t, "static", narrowCase{changed: []string{unrelatedDoc, f}})
		if s.Gosec != "all" {
			t.Errorf("static mutant %s: gosec=%s, want all", f, s.Gosec)
		}
	}
}

// Every fail-open path gives the full answer, and so does every event other
// than merge_group, whatever the diff.
func TestMGNarrowFailsOpen(t *testing.T) {
	many := make([]string, 300)
	for i := range many {
		many[i] = fmt.Sprintf("docs/fuzzing/n%d.md", i)
	}
	cases := map[string]narrowCase{
		"pull_request":                {event: "pull_request", changed: []string{unrelatedDoc}, sel: selected()},
		"push":                        {event: "push", changed: []string{unrelatedDoc}, sel: selected()},
		"schedule":                    {event: "schedule", changed: []string{unrelatedDoc}, sel: selected()},
		"workflow_dispatch":           {event: "workflow_dispatch", changed: []string{unrelatedDoc}, sel: selected()},
		"unavailable diff":            {changed: nil, sel: selected()},
		"300 files (compare API cap)": {changed: many, sel: selected()},
		"path with a space":           {changed: []string{unrelatedDoc, "docs/a b.md"}, sel: selected()},
		"select-affected mode=full":   {changed: []string{unrelatedDoc}, sel: `{"mode":"full","reason":"canned"}`},
		"select-affected garbage":     {changed: []string{unrelatedDoc}, sel: `not json`},
	}
	for name, c := range cases {
		a, kv := runNarrow(t, "adr", c)
		if !isFullAdr(a) || kv["closures"] != "run" || kv["conformance"] != "run" {
			t.Errorf("%s: adr = %+v / %v, want both ledgers in full", name, a, kv)
		}
		if name == "select-affected mode=full" || name == "select-affected garbage" {
			continue // static does not consult select-affected
		}
		s, _ := runNarrow(t, "static", c)
		if !isFullStatic(s) {
			t.Errorf("%s: static = %+v, want gosec=all and no govulncheck answer", name, s)
		}
	}
}

// A diff that affects one ledger package verifies exactly that package's
// security-closure rows (plus the manual rows), in a ledger check-closures.sh
// reads unchanged.
func TestMGNarrowFiltersClosureRowsToAffectedPackages(t *testing.T) {
	root, _ := filepath.Abs(filepath.Join("..", ".."))
	gen := exec.Command(filepath.Join(root, "scripts/gen-security"+"-closures-tsv.sh"), "--stdout")
	gen.Dir = root
	full, err := gen.Output()
	if err != nil {
		t.Fatalf("gen-security-closures-tsv.sh: %v", err)
	}
	pkg := "./" + "internal/storage/st" + "ore"
	var want []string
	manual := 0
	for line := range strings.SplitSeq(string(full), "\n") {
		cols := strings.Split(line, "\t")
		if strings.HasPrefix(line, "#") || len(cols) < 4 {
			continue
		}
		if cols[3] == "manual" {
			manual++
		} else if cols[1] == pkg {
			want = append(want, cols[0])
		}
	}
	if len(want) == 0 {
		t.Fatalf("no security-closure row names %s any more: pick another package for this test", pkg)
	}
	changed := "internal/storage/store/advisory_l" + "ock_session.go"
	a, kv := runNarrow(t, "adr", narrowCase{changed: []string{changed}, sel: selected(mod + "/internal/storage/store")})
	if a.Closures != "filter" || a.ClosuresLedger == "" || kv["closures_ledger"] != a.ClosuresLedger {
		t.Fatalf("adr = %+v / %v, want closures=filter with a ledger file", a, kv)
	}
	b, err := os.ReadFile(a.ClosuresLedger)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	gotManual := 0
	for line := range strings.SplitSeq(strings.TrimSpace(string(b)), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 7 {
			t.Fatalf("filtered row %q has %d columns, want the ledger's 7", line, len(cols))
		}
		switch {
		case cols[3] == "manual":
			gotManual++
		case cols[1] != pkg:
			t.Errorf("filtered ledger holds row %s of %s, which this diff cannot affect", cols[0], cols[1])
		default:
			got = append(got, cols[0])
		}
	}
	if len(got) != len(want) || gotManual != manual {
		t.Errorf("filtered ledger: %d test rows + %d manual, want %d + %d", len(got), gotManual, len(want), manual)
	}
	// A self-test fixture change keeps both ledgers' self-tests alive even when
	// no row is affected.
	fixture := "internal/securefiles/zz_fixt" + "ure_test.go"
	a, _ = runNarrow(t, "adr", narrowCase{changed: []string{fixture}, sel: selected()})
	if a.Closures == "skip" || a.Conformance == "skip" {
		t.Errorf("self-test fixture change: adr = %+v, want neither ledger skipped", a)
	}
}

// gosec narrows to the root-module packages holding a changed non-test .go
// file, never to a test-only, other-module, nested-module or deleted file.
func TestMGNarrowGosecScope(t *testing.T) {
	code := "internal/storage/store/advisory_l" + "ock_session.go"
	s, _ := runNarrow(t, "static", narrowCase{changed: []string{code, unrelatedTest}})
	if want := "./" + "internal/storage/st" + "ore"; s.Gosec != want {
		t.Errorf("one changed code file: static = %+v, want gosec=%s", s, want)
	}
	for _, f := range []string{
		unrelatedTest,
		"internal/storage/store/deleted_b" + "y_this_pr.go",
		"cli/cmd/access" + "review.go",
		"devtools/familycheck/ma" + "in.go",
		"internal/core/testdata/lockorder/ok/o" + "k.go",
	} {
		s, _ := runNarrow(t, "static", narrowCase{changed: []string{f}})
		if s.Gosec != "none" {
			t.Errorf("%s: gosec=%s, want none (outside the root module's gosec ./... or not code)", f, s.Gosec)
		}
	}
}

// CI-MG-NARROW-FIX-1: govulncheck is never narrowed. A new advisory fails an
// unchanged tree (CI-REPLAY-1: 6 merge_group runs failed on new Go stdlib
// advisories on 2026-12-11 that the old rule would have skipped), so the static
// answer carries no govulncheck key at all on any path: an empty diff, an
// unavailable or capped diff, an unsafe path, an unrelated or code-only diff,
// the old govulncheck triggers, a non-merge_group event, and a script error.
// The workflow side (the govulncheck step reads no narrow output) is pinned by
// TestMGNarrowNeverGatesGovulncheck in scripts/ci/guardinputs.
func TestMGNarrowNeverSkipsGovulncheck(t *testing.T) {
	many := make([]string, 300)
	for i := range many {
		many[i] = fmt.Sprintf("docs/fuzzing/n%d.md", i)
	}
	cases := map[string]narrowCase{
		"empty diff":                  {changed: []string{}},
		"unavailable diff":            {changed: nil},
		"300 files (compare API cap)": {changed: many},
		"path with a space":           {changed: []string{unrelatedDoc, "docs/a b.md"}},
		"unrelated diff":              {changed: []string{unrelatedDoc, unrelatedWeb, unrelatedTest}},
		"one code file":               {changed: []string{"internal/storage/store/advisory_l" + "ock_session.go"}},
		"go.mod":                      {changed: []string{"go" + ".mod"}},
		"govulncheck exception":       {changed: []string{"docs/govulncheck-exceptions.d/GO-2" + "099-1.tsv"}},
		"pull_request":                {event: "pull_request", changed: []string{unrelatedDoc}},
		"push":                        {event: "push", changed: []string{unrelatedDoc}},
		// An unreadable changed list raises inside the script: it must fail
		// open (exit 0, full answer).
		"script error (fail open)": {changedFile: filepath.Join(t.TempDir(), "missing.txt")},
	}
	for name, c := range cases {
		s, kv := runNarrow(t, "static", c)
		if s.Govulncheck != "" {
			t.Errorf("%s: static answered govulncheck=%q, want no govulncheck answer (it always runs)", name, s.Govulncheck)
		}
		if v, ok := kv["govulncheck"]; ok {
			t.Errorf("%s: GITHUB_OUTPUT has govulncheck=%q, want no such line", name, v)
		}
		if strings.Contains(strings.ToLower(s.Reason), "govulncheck skip") {
			t.Errorf("%s: reason %q says govulncheck skips", name, s.Reason)
		}
		if name == "script error (fail open)" && (!isFullStatic(s) || !strings.Contains(s.Reason, "narrowing failed")) {
			t.Errorf("%s: static = %+v, want the fail-open full answer", name, s)
		}
	}
}
