// registry_literals_baseline_test.go — the machine check behind CLAUDE.md "Test
// registry tables" and REGISTRY-ENTRIES.md: a row is a NEW FILE calling a
// register… function from init(); the declared literals stay empty and are never
// appended to. Same guard as server/faultops/registry_literals_baseline_test.go.
//
// TestCoreRegistryLiterals_DoNotGrow parses every *_test.go file of this package
// (go/parser, no regexp), finds the top-level `var <name> = <composite literal>`
// of each table listed in REGISTRY-ENTRIES.md and fails when the literal has more
// elements than registryLiteralBaseline (the size on main when this guard
// landed: 0 for all). A baseline may only be lowered; a PR that raises one is
// the thing to review. mfaStepUpPurposeAllowlist and bestEffortCallAllowlist live
// in internal/core/guards and are checked there.
//
// What it does NOT check:
//   - a row added through a different variable (a new table, a second literal
//     assigned in an init(), an append() to the table outside a register… func);
//   - that each entry file uses the register… function or the file name pattern;
//   - a literal rewritten in place (one element swapped for another keeps the
//     count);
//   - a table renamed or moved out of this package's _test.go files: the test
//     then fails with "declared 0 times", it never passes silently.
//
// Reports through guardrules.Rollout, so while docs/guard-rollout.d lists it the
// guard only logs on pull requests and is blocking on main.
package core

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
// literal; `var x map[..]..{}` and `var x []T` (no literal) count 0.
var registryLiteralBaseline = map[string]int{
	"g4FuzzSeedPrograms":         0,
	"pendingSeedFix":             0,
	"secretNodesRawSQLAllowlist": 0,
}

// registryLiteralLen returns the number of elements in the composite literal
// that initialises the top-level var `name` in src; a var with no initialiser or
// a make(...) call counts 0. found is false when src declares no such var.
func registryLiteralLen(src, name string) (n int, found bool, err error) {
	f, err := parser.ParseFile(token.NewFileSet(), "", src, parser.SkipObjectResolution)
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

// dir-listing-ok: lists this package's own *_test.go files (the registry tables are declared in test files), not core sources
func TestCoreRegistryLiterals_DoNotGrow(t *testing.T) {
	g := guardrules.Rollout(t)
	dir := srcpath.PkgDir()
	files, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no *_test.go files in %s (err %v): the guard would check nothing", dir, err)
	}
	names := make([]string, 0, len(registryLiteralBaseline))
	for n := range registryLiteralBaseline {
		names = append(names, n)
	}
	sort.Strings(names)
	type decl struct {
		file string
		n    int
	}
	found := map[string][]decl{}
	for _, p := range files {
		b, err := os.ReadFile(p) // #nosec G304 -- a *_test.go file of this package, listed by Glob above
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		for _, name := range names {
			if !strings.Contains(string(b), name) {
				continue
			}
			n, ok, err := registryLiteralLen(string(b), name)
			if err != nil {
				t.Fatalf("parse %s: %v", p, err)
			}
			if ok {
				found[name] = append(found[name], decl{filepath.Base(p), n})
			}
		}
	}
	for _, name := range names {
		ds := found[name]
		switch {
		case len(ds) != 1:
			g.Errorf("registry table %s is declared %d times in the *_test.go files of %s (want exactly 1); if it was renamed or moved, update registryLiteralBaseline and REGISTRY-ENTRIES.md", name, len(ds), dir)
		case ds[0].n > registryLiteralBaseline[name]:
			g.Errorf("%s (%s) has %d elements in its declared literal, baseline %d: rows are never appended to the declaration. Add ONE new file per row that calls its register… function from init(), as internal/core/REGISTRY-ENTRIES.md says", name, ds[0].file, ds[0].n, registryLiteralBaseline[name])
		case ds[0].n < registryLiteralBaseline[name]:
			t.Logf("%s (%s) has %d elements, below its baseline %d: lower registryLiteralBaseline[%q] to %d", name, ds[0].file, ds[0].n, registryLiteralBaseline[name], name, ds[0].n)
		}
	}
}

// TestRegistryLiteralLen_Calibration: the counter on a known-good and known-bad
// source, so a parser change cannot turn the guard into one that always passes.
func TestRegistryLiteralLen_Calibration(t *testing.T) {
	const src = `package p
var empty = []int{}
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
		{"empty", 0, true}, {"three", 3, true}, {"m", 2, true},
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
