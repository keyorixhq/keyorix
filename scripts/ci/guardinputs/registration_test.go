package main

// GUARD-ATOMIC-1: registering a guard is one atomic action.
//
// A guard test, its ledger row (scripts/ci/guard-inputs.d), its rollout row
// (docs/guard-rollout.d), the invariant that cites it (<pkg>/INVARIANTS.d) and
// the CI hook of a scripts/ci check are separate files, so a PR could add one
// without the others and review only caught it by reading (#4076: a guard test
// that reads docs/UPGRADING.md landed without its guard-inputs row; the repo's
// own coverage test stayed green because a docs change still runs the Go jobs).
//
// registrationFindings derives every pairing from the tree and returns one
// finding per broken pair, in both directions:
//
//	REG-1 a guard test (see isRegistrableGuard) has no guard-inputs row
//	REG-2 a guard-inputs row names a test file that is gone or has no Test func
//	REG-3 a guard-rollout row names a test that is gone, lives in another
//	      package than the row says, or does not report through Rollout(t)
//	REG-4 an INVARIANTS.md / INVARIANTS.d entry cites a Test/Fuzz func that does
//	      not exist
//	REG-5 a named guard test (Test*Guard, TestEvery*, ...) sits in a package
//	      with invariants and no invariant file there names it
//	REG-6 a scripts/ci check script is run by no workflow, Makefile or script
//	REG-7 a grandfather entry no longer matches a violation (delete the line)
//
// REG-1, REG-5 and REG-6 had violations on main when the guard landed; those
// are listed in scripts/ci/guard-registration-baseline.txt, which can only
// shrink (REG-7). A missing docs/guard-rollout.d row is deliberately NOT a
// finding: no row is the blocking mode, so omitting it fails closed.
//
// What it does not see: a guard that reads files through a helper in another
// package (readsOf resolves string literals and root walks in the file
// itself), a test cited in prose without backticks, and a script that is only
// mentioned in a comment of a workflow (the reference is a substring match on
// the file name).

import (
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

const registrationBaseline = "scripts/ci/guard-registration-baseline.txt"

var (
	anyFuncRE = regexp.MustCompile(`(?m)^func ((?:Test|Fuzz)[A-Za-z0-9_]*)\(`)
	// namedGuardRE is the tight form of run-guards.sh's NAME_RX: the name ENDS
	// in Guard/Sweep/Completeness or starts with TestEvery/TestNoRaw. (NAME_RX
	// also matches "Guard" in the middle of a name, which is mostly a unit test
	// of a guard clause, not a repo guard.)
	namedGuardRE = regexp.MustCompile(`^(Test[A-Za-z0-9_]*(Guard|Sweep|Completeness)|TestEvery[A-Za-z0-9_]*|TestNoRaw[A-Za-z0-9_]*)$`)
	invFileRE    = regexp.MustCompile(`(^|/)INVARIANTS\.md$|(^|/)INVARIANTS\.d/[^/]+\.md$`)
	// invCiteRE: a backticked Test/Fuzz name; group 2 is what follows the
	// identifier inside the backticks ("*" or "/sub" or a call).
	invCiteRE      = regexp.MustCompile("`((?:Test|Fuzz)[A-Za-z0-9_]+)([^`]*)`")
	ciScriptRE     = regexp.MustCompile(`^scripts/ci/[^/]+\.(sh|py)$`)
	ciSelfTestRE   = regexp.MustCompile(`[-_](self)?(test|unittest)\.(sh|py)$`)
	hookFileRE     = regexp.MustCompile(`^(\.github/(workflows|actions)/|Makefile|makefiles/|scripts/|\.githooks/|deploy/.*Dockerfile)`)
	testSourceRE   = regexp.MustCompile(`(_test\.go|[-_](self)?(test|unittest)\.(sh|py))$`)
	proseRE        = regexp.MustCompile(`\.(md|txt|tsv)$`)
	rolloutCallRE  = regexp.MustCompile(`guardrules\.Rollout\(|\bRollout\(t\)`)
	findingKeySepa = " "
)

// citeResolves: a cited name is a real func, or a prefix pattern ("TestRun_",
// "TestRun*") that at least one real func starts with.
func citeResolves(name, rest string, allFuncs map[string][]string) bool {
	if len(allFuncs[name]) > 0 {
		return true
	}
	if !strings.HasSuffix(name, "_") && !strings.HasPrefix(rest, "*") {
		return false
	}
	for n := range allFuncs {
		if strings.HasPrefix(n, name) {
			return true
		}
	}
	return false
}

// regModel is everything registrationFindings looks at, in memory, so the
// mutant tests can remove a row or a file without touching the working tree.
type regModel struct {
	tracked    []string
	src        map[string]string // contents of every tracked file the checks read
	guardRows  []Row             // guard-inputs rows (legacy file and fragments)
	rolloutRow map[string]guardrules.RolloutRow
	readers    map[string]*reader // test files that read repo paths (readsOf)
	baseline   map[string]bool    // "REG-n path" -> grandfathered
	funcs      *funcMemo          // funcsOf results, shared by every clone
}

// funcMemo remembers the Test/Fuzz funcs of a file for as long as its source
// is the one they were read from. registrationFindings runs once per mutant
// and used to read every test file's source through anyFuncRE each time; a
// mutant that replaces a file's source gets a fresh read of that file only.
type funcMemo struct {
	mu sync.Mutex
	by map[string]memoFuncs
}

type memoFuncs struct {
	src   string
	funcs []string
}

var (
	regModelOnce sync.Once
	regModelReal *regModel
)

// loadRegModel returns the model of the real tree, built once per test binary
// (about 4 s). Callers that mutate it must clone() first.
func loadRegModel(t *testing.T) *regModel {
	t.Helper()
	regModelOnce.Do(func() { regModelReal = buildRegModel(t) })
	return regModelReal
}

// regTrackedFiles is trackedFiles, except that a tree without .git (the
// exported trees scripts/guard-meets-open-prs.sh runs a guard in) is walked.
func regTrackedFiles(t *testing.T, root string) []string {
	t.Helper()
	if _, err := os.Stat(filepath.Join(root, ".git")); err == nil {
		return trackedFiles(t, root)
	}
	var files []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == "node_modules" || n == ".scratch" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 100 {
		t.Fatalf("walk of %s found %d files: not a repo tree", root, len(files))
	}
	return files
}

func buildRegModel(t *testing.T) *regModel {
	t.Helper()
	root := repoRoot(t)
	tracked := regTrackedFiles(t, root)
	m := &regModel{tracked: tracked, src: map[string]string{}, rolloutRow: map[string]guardrules.RolloutRow{}, readers: map[string]*reader{}, baseline: map[string]bool{}, funcs: &funcMemo{by: map[string]memoFuncs{}}}
	rows, err := LoadMap(filepath.Join(root, DefaultMap))
	if err != nil {
		t.Fatal(err)
	}
	m.guardRows = rows
	for _, f := range tracked {
		switch {
		case strings.HasSuffix(f, "_test.go"), invFileRE.MatchString(f), hookFileRE.MatchString(f), strings.HasPrefix(f, guardrules.RolloutDir+"/"), f == registrationBaseline:
			if strings.Contains(f, "node_modules/") || strings.Contains(f, "/testdata/") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(root, f)) // #nosec G304 -- tracked repo file
			if err != nil {
				t.Fatal(err)
			}
			m.src[f] = string(b)
		}
	}
	for _, f := range tracked {
		if strings.HasPrefix(f, guardrules.RolloutDir+"/") && strings.HasSuffix(f, ".tsv") {
			row, err := guardrules.ParseRolloutRow(f, []byte(m.src[f]))
			if err != nil {
				t.Fatal(err)
			}
			m.rolloutRow[row.Test] = row
		}
	}
	for _, r := range readers(t, root, tracked) {
		m.readers[r.file] = r
	}
	for line := range strings.SplitSeq(m.src[registrationBaseline], "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			m.baseline[line] = true
		}
	}
	return m
}

func (m *regModel) clone() *regModel {
	c := *m
	c.tracked = append([]string(nil), m.tracked...)
	c.guardRows = append([]Row(nil), m.guardRows...)
	c.src = maps.Clone(m.src)
	c.rolloutRow = maps.Clone(m.rolloutRow)
	c.readers = maps.Clone(m.readers)
	c.baseline = maps.Clone(m.baseline)
	return &c
}

// removeFile drops a tracked file from the model (a deleted test or script).
func (m *regModel) removeFile(f string) {
	var keep []string
	for _, t := range m.tracked {
		if t != f {
			keep = append(keep, t)
		}
	}
	m.tracked = keep
	delete(m.src, f)
	delete(m.readers, f)
}

// funcsOf returns the Test/Fuzz funcs declared in f. The slice is shared:
// callers must not modify it.
func (m *regModel) funcsOf(f string) []string {
	src := m.src[f]
	m.funcs.mu.Lock()
	hit, ok := m.funcs.by[f]
	m.funcs.mu.Unlock()
	if ok && hit.src == src {
		return hit.funcs
	}
	var out []string
	for _, s := range anyFuncRE.FindAllStringSubmatch(src, -1) {
		out = append(out, s[1])
	}
	m.funcs.mu.Lock()
	m.funcs.by[f] = memoFuncs{src: src, funcs: out}
	m.funcs.mu.Unlock()
	return out
}

// isRegistrableGuard: a test file that reads a tracked NON-Go file outside its
// own package directory (docs, deploy, scripts, workflows ...). A file that
// reads only Go sources or its own testdata is covered by the Go jobs it
// already runs in, so a ledger row would say nothing.
func (m *regModel) isRegistrableGuard(f string) bool {
	r, ok := m.readers[f]
	if !ok {
		return false
	}
	dir := path.Dir(f)
	for p := range r.reads {
		if path.Ext(p) != ".go" && !strings.HasPrefix(p, dir+"/") && !strings.Contains(p, "testdata/") {
			return true
		}
	}
	return false
}

func registrationFindings(m *regModel) []string {
	var out []string
	add := func(id, subject, msg string) { out = append(out, id+findingKeySepa+subject+": "+msg) }

	hasRow := map[string]bool{}
	for _, r := range m.guardRows {
		hasRow[r.File] = true
	}
	isTracked := map[string]bool{}
	for _, f := range m.tracked {
		isTracked[f] = true
	}
	allFuncs := map[string][]string{} // func name -> files declaring it
	for _, f := range m.tracked {
		if strings.HasSuffix(f, "_test.go") {
			for _, n := range m.funcsOf(f) {
				allFuncs[n] = append(allFuncs[n], f)
			}
		}
	}

	// REG-1: guard test without a ledger row.
	for _, f := range m.tracked {
		if strings.HasSuffix(f, "_test.go") && m.isRegistrableGuard(f) && !hasRow[f] {
			add("REG-1", f, "reads repo files outside its package but has no row in "+FragmentDir(DefaultMap)+"; add ONE fragment "+FragmentDir(DefaultMap)+"/"+strings.ReplaceAll(f, "/", "__")+".tsv (file, globs, note)")
		}
	}
	// REG-2: ledger row without its test.
	for _, r := range m.guardRows {
		if !isTracked[r.File] || len(m.funcsOf(r.File)) == 0 {
			add("REG-2", r.File, r.Where()+" names a test file that is not tracked or declares no Test func; delete the row with the test")
		}
	}
	// REG-3: rollout row without its test.
	var rolloutNames []string
	for n := range m.rolloutRow {
		rolloutNames = append(rolloutNames, n)
	}
	sort.Strings(rolloutNames)
	for _, n := range rolloutNames {
		row := m.rolloutRow[n]
		var inPkg string
		for _, f := range allFuncs[n] {
			if path.Dir(f) == path.Clean(row.Package) {
				inPkg = f
			}
		}
		switch {
		case len(allFuncs[n]) == 0:
			add("REG-3", guardrules.RolloutDir+"/"+n+".tsv", "no func "+n+" in any tracked _test.go file")
		case inPkg == "":
			add("REG-3", guardrules.RolloutDir+"/"+n+".tsv", fmt.Sprintf("%s is declared in %v, not in the row's package %q", n, allFuncs[n], row.Package))
		case !rolloutCallRE.MatchString(m.src[inPkg]):
			add("REG-3", guardrules.RolloutDir+"/"+n+".tsv", inPkg+" never reports through guardrules.Rollout(t), so the row changes nothing")
		}
	}
	// REG-4 and REG-5: invariants against tests, both ways.
	invDirs := map[string]string{} // package dir -> all invariant text there
	for _, f := range m.tracked {
		if !invFileRE.MatchString(f) {
			continue
		}
		dir := path.Dir(f)
		dir = strings.TrimSuffix(dir, "/INVARIANTS.d")
		if dir == "INVARIANTS.d" {
			dir = "."
		}
		invDirs[dir] += "\n" + m.src[f]
		seen := map[string]bool{}
		for _, c := range invCiteRE.FindAllStringSubmatch(m.src[f], -1) {
			if seen[c[1]] {
				continue
			}
			seen[c[1]] = true
			if !citeResolves(c[1], c[2], allFuncs) {
				add("REG-4", f, "cites `"+c[1]+"`, which no tracked _test.go file declares; fix the name or mark the invariant UNGUARDED")
			}
		}
	}
	for n, files := range allFuncs {
		if !namedGuardRE.MatchString(n) {
			continue
		}
		for _, f := range files {
			text, ok := invDirs[path.Dir(f)]
			if ok && !strings.Contains(text, n) {
				add("REG-5", f+"::"+n, "package has INVARIANTS but no invariant names this guard; add or extend a <pkg>/INVARIANTS.d/INV-*.md entry with Guard: `"+n+"`")
			}
		}
	}
	// REG-6: scripts/ci check without a CI hook. The files that can be a hook
	// do not depend on the script, so they are picked once, not once per script.
	var hooks []string
	for h := range m.src {
		// Prose (README, ledgers, this check's own baseline) is not a hook.
		if testSourceRE.MatchString(h) || !hookFileRE.MatchString(h) || !isTracked[h] || proseRE.MatchString(h) {
			continue
		}
		hooks = append(hooks, h)
	}
	for _, f := range m.tracked {
		if !ciScriptRE.MatchString(f) || ciSelfTestRE.MatchString(f) {
			continue
		}
		base := path.Base(f)
		hooked := false
		for _, h := range hooks {
			if h != f && strings.Contains(m.src[h], base) {
				hooked = true
				break
			}
		}
		if !hooked {
			add("REG-6", f, "no workflow, Makefile or other script runs "+base+"; wire it in the same PR or delete it")
		}
	}

	// Grandfathering: drop baselined findings, then flag stale baseline lines.
	var kept []string
	live := map[string]bool{}
	for _, fnd := range out {
		key, _, _ := strings.Cut(fnd, ": ")
		if m.baseline[key] {
			live[key] = true
			continue
		}
		kept = append(kept, fnd)
	}
	var stale []string
	for key := range m.baseline {
		if !live[key] {
			stale = append(stale, key)
		}
	}
	sort.Strings(stale)
	for _, key := range stale {
		id, subject, _ := strings.Cut(key, findingKeySepa)
		kept = append(kept, "REG-7"+findingKeySepa+subject+": "+registrationBaseline+" lists "+id+" for it but it no longer violates; delete that line")
	}
	sort.Strings(kept)
	return kept
}

// TestEveryGuardIsRegistered is the CI check: the tree has no unpaired guard,
// ledger row, rollout row, invariant citation or scripts/ci hook.
func TestEveryGuardIsRegistered(t *testing.T) {
	g := guardrules.Rollout(t)
	m := loadRegModel(t)
	if len(m.readers) < 100 || len(m.guardRows) < 100 {
		t.Fatalf("model is empty (%d readers, %d ledger rows): the guard would be vacuous", len(m.readers), len(m.guardRows))
	}
	for _, f := range registrationFindings(m) {
		g.Error(f)
	}
	t.Logf("registration model: %d reader files, %d ledger rows, %d rollout rows, %d grandfathered", len(m.readers), len(m.guardRows), len(m.rolloutRow), len(m.baseline))
}
