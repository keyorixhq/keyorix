package admin

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestEveryDEKRotatingAdminCommandRefusesForce: the family guard for
// rotate_force_cross_replica_postgres_test.go (REVIEW-3750-DEEP-1 F1: the guard
// had been added to `admin encryption rotate` only, and `admin encryption
// auth-encryption rotate --force` still ran the same RotateDEKWithSweep next to
// live replicas). Every function in this package's non-test files that calls,
// directly or through internal/encryption or internal/encryptionops, anything
// that reaches Service.RotateDEKWithSweep must call refuseForcedDEKRotation
// before that call.
//
// Reachability is by function/method NAME across the non-test files of those
// two packages, so it over-approximates (a name collision adds a site, it never
// hides one). Not seen: a call through a function value or an interface method
// whose name differs from the implementation's.
func TestEveryDEKRotatingAdminCommandRefusesForce(t *testing.T) {
	reach := namesReaching(t, "RotateDEKWithSweep",
		filepath.Join("..", "..", "internal", "encryption"),
		filepath.Join("..", "..", "internal", "encryptionops"))
	requireRefusalBeforeReach(t, reach, "refuseForcedDEKRotation", "RotateDEKWithSweep",
		"refuseForcedDEKRotation(cfg, dryRun)", "rotate the DEK", []string{"runAuthRotate", "runEncRotate"})
}

// TestEveryKEKChangingAdminCommandRefusesForce: the same family guard for a
// KEK change (FABLE-INFOSEC-HA-1 F1, decision D1). Every function in this
// package's non-test files that reaches encryption.PrepareKEKEpochChange (the
// first database step of rotate-kek and migrate-provider) must call
// refuseForcedKEKChange before that call. Same reachability and limits as
// TestEveryDEKRotatingAdminCommandRefusesForce.
func TestEveryKEKChangingAdminCommandRefusesForce(t *testing.T) {
	reach := namesReaching(t, "PrepareKEKEpochChange",
		filepath.Join("..", "..", "internal", "encryption"),
		filepath.Join("..", "..", "internal", "encryptionops"))
	requireRefusalBeforeReach(t, reach, "refuseForcedKEKChange", "PrepareKEKEpochChange",
		"refuseForcedKEKChange(cfg, command)", "change the KEK", []string{"runEncMigrateProvider", "runEncRotateKEK"})
}

// requireRefusalBeforeReach fails for every function in this package's
// non-test files that calls a name in reach (through a selector, i.e. into
// another package) without calling refuse before it, and fails if any of want
// (sorted) is not among the functions found, so the scan cannot go vacuous.
func requireRefusalBeforeReach(t *testing.T, reach map[string]bool, refuse, target, refuseCall, action string, want []string) {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var sites []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Name.Name == refuse {
				continue
			}
			var firstReach, firstRefuse token.Pos
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch name := calleeName(call); {
				case name == refuse:
					if !firstRefuse.IsValid() || call.Pos() < firstRefuse {
						firstRefuse = call.Pos()
					}
				case reach[name]:
					if _, isSel := call.Fun.(*ast.SelectorExpr); !isSel {
						return true // a same-package helper of that name is not one of theirs
					}
					if !firstReach.IsValid() || call.Pos() < firstReach {
						firstReach = call.Pos()
					}
				}
				return true
			})
			if !firstReach.IsValid() {
				continue
			}
			sites = append(sites, fn.Name.Name)
			if !firstRefuse.IsValid() || firstRefuse > firstReach {
				t.Errorf("%s: %s reaches %s at %s without calling %s before it: --force would %s next to live replicas on PostgreSQL",
					fset.Position(fn.Pos()), fn.Name.Name, target, fset.Position(firstReach), refuseCall, action)
			}
		}
	}
	sort.Strings(sites)
	t.Logf("admin functions reaching %s: %v", target, sites)
	for _, w := range want {
		if i := sort.SearchStrings(sites, w); i == len(sites) || sites[i] != w {
			t.Errorf("the scan did not find %s among the functions reaching %s (%v): the reachability analysis is broken", w, target, sites)
		}
	}
}

// namesReaching returns the set of function and method names, declared in the
// non-test files of dirs, that call target directly or transitively (by name),
// plus target itself.
func namesReaching(t *testing.T, target string, dirs ...string) map[string]bool {
	t.Helper()
	calls := map[string]map[string]bool{}
	fset := token.NewFileSet()
	for _, dir := range dirs {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		if len(files) == 0 {
			t.Fatalf("no Go files in %s", dir)
		}
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, name, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range f.Decls {
				fn, ok := d.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				set := calls[fn.Name.Name]
				if set == nil {
					set = map[string]bool{}
					calls[fn.Name.Name] = set
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					if call, ok := n.(*ast.CallExpr); ok {
						if c := calleeName(call); c != "" {
							set[c] = true
						}
					}
					return true
				})
			}
		}
	}
	reach := map[string]bool{target: true}
	for changed := true; changed; {
		changed = false
		for fn, callees := range calls {
			if reach[fn] {
				continue
			}
			for c := range callees {
				if reach[c] {
					reach[fn], changed = true, true
					break
				}
			}
		}
	}
	return reach
}

func calleeName(call *ast.CallExpr) string {
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}
