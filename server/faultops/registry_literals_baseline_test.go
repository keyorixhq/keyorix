// registry_literals_baseline_test.go — the machine check behind CLAUDE.md "Test
// registry tables" and REGISTRY-ENTRIES.md: a row is a NEW FILE calling a
// register… function from init(); the declared literals stay as they are and are
// never appended to.
//
// TestFaultopsRegistryLiterals_DoNotGrow parses every *_test.go file of this package
// (go/parser, no regexp), finds the top-level `var <name> = <composite literal>`
// of each registry table listed in REGISTRY-ENTRIES.md and fails when the
// literal has more elements than registryLiteralBaseline says. The baseline is
// the size on main when this guard landed: 0 for every table (the knownOpenTolerances
// literal holds comments only since AUDIT-MUTATION-TX-1). A baseline may only be
// LOWERED; raising it defeats the guard, and a PR that raises it is the thing to review.
//
// What it does NOT check:
//   - a row added through a different variable (a new table, a second literal
//     assigned in an init(), an append() to the table outside a register… func);
//   - that each entry file uses the register… function or the file name pattern;
//   - a literal rewritten in place (one element swapped for another keeps the
//     count), or one that shrank below its baseline (the log says so);
//   - a table renamed or moved out of this package's _test.go files: the test
//     then fails with "not found", it never passes silently.
//
// Reports through guardrules.Rollout, so while docs/guard-rollout.d lists it the
// guard only logs on pull requests and is blocking on main.
package faultops

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// registryLiteralBaseline: element count of each registry table's declared
// literal. Tables from REGISTRY-ENTRIES.md; `var x []T` (no literal) counts 0.
var registryLiteralBaseline = map[string]int{
	"knownOpenTolerances":                0,
	"opScopedBestEffortTables":           0,
	"effectThenErrorExtraExclusions":     0,
	"bestEffortTables":                   0,
	"nonLoadBearingAuthzReadExceptions":  0,
	"multiStepAmbiguousCommitExceptions": 0,
	"oracleAByDesignErrors":              0,
	"toleranceDeadPendingTriage":         0,
	"toleranceStalenessUndrivable":       0,
	"userCreateLostAckSites":             0,
}

// registryLiteralLen returns the number of elements in the composite literal
// that initialises the top-level var `name` in src; a var with no initialiser or
// a make(...) call counts 0. found is false when src declares no such var.
func registryLiteralLen(src, name string) (n int, found bool, err error) {
	f, err := parser.ParseFile(token.NewFileSet(), "src.go", src, parser.SkipObjectResolution)
	if err != nil {
		return 0, false, err
	}
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		for _, spec := range gd.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, id := range vs.Names {
				if id.Name != name {
					continue
				}
				if i < len(vs.Values) {
					if cl, ok := vs.Values[i].(*ast.CompositeLit); ok {
						return len(cl.Elts), true, nil
					}
				}
				return 0, true, nil
			}
		}
	}
	return 0, false, nil
}

func TestFaultopsRegistryLiterals_DoNotGrow(t *testing.T) {
	g := guardrules.Rollout(t)
	dir := srcpath.PkgDir()
	files, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no *_test.go files in %s (err %v): the guard would check nothing", dir, err)
	}
	sources := make(map[string]string, len(files))
	for _, p := range files {
		b, err := os.ReadFile(p) // #nosec G304 -- a *_test.go file of this package, listed by Glob above
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		sources[filepath.Base(p)] = string(b)
	}
	names := make([]string, 0, len(registryLiteralBaseline))
	for n := range registryLiteralBaseline {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		var got, where int
		var file string
		for _, base := range sortedKeys(sources) {
			if !strings.Contains(sources[base], name) {
				continue
			}
			n, found, err := registryLiteralLen(sources[base], name)
			if err != nil {
				t.Fatalf("parse %s: %v", base, err)
			}
			if found {
				got, file = n, base
				where++
			}
		}
		switch {
		case where != 1:
			g.Errorf("registry table %s is declared %d times in the *_test.go files of %s (want exactly 1); if it was renamed or moved, update registryLiteralBaseline and REGISTRY-ENTRIES.md", name, where, dir)
		case got > registryLiteralBaseline[name]:
			g.Errorf("%s (%s) has %d elements in its declared literal, baseline %d: rows are never appended to the declaration. Add ONE new file per row that calls its register… function from init(), as server/faultops/REGISTRY-ENTRIES.md says", name, file, got, registryLiteralBaseline[name])
		case got < registryLiteralBaseline[name]:
			t.Logf("%s (%s) has %d elements, below its baseline %d: lower registryLiteralBaseline[%q] to %d", name, file, got, registryLiteralBaseline[name], name, got)
		}
	}
}

func sortedKeys(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// TestRegistryLiteralLen_Calibration: the counter on a known-good and known-bad
// source, so a parser change cannot turn the guard into one that always passes.
func TestRegistryLiteralLen_Calibration(t *testing.T) {
	const src = `package p
var empty = []int{}
var oneRow = []int{1}
var three = []int{
	1, // comment
	2,
	3,
}
var m = map[string]int{"a": 1, "b": 2}
var nolit []int
var made = make(map[string]int)
var (
	grouped = []int{7, 8}
)
`
	cases := []struct {
		name  string
		want  int
		found bool
	}{
		{"empty", 0, true}, {"oneRow", 1, true}, {"three", 3, true}, {"m", 2, true},
		{"nolit", 0, true}, {"made", 0, true}, {"grouped", 2, true}, {"absent", 0, false},
	}
	for _, c := range cases {
		n, found, err := registryLiteralLen(src, c.name)
		if err != nil || n != c.want || found != c.found {
			t.Errorf("registryLiteralLen(%q) = %d, %v, %v; want %d, %v", c.name, n, found, err, c.want, c.found)
		}
	}
	if _, _, err := registryLiteralLen("package p\nvar x = [", "x"); err == nil {
		t.Error("a source that does not parse must be an error, not zero elements")
	}
}
