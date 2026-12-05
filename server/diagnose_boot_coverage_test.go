// diagnose_boot_coverage_test.go -- DIAGNOSE-BOOT-PARITY-1 item 4: a ratchet.
// #5161: `admin diagnose` said "all startup checks passed" on a config the server
// refused to boot, because a refusal had been added to the boot path and nobody
// added it to diagnose. This fails when a refusal is added to the boot sequence
// without being either run by diagnose or named, with a reason, in
// admin.BootCoverage (which diagnose prints as a [SKIP] line).
//
// What it recognises as a boot step (a different shape is NOT seen; add it to
// bootSteps and to admin.BootCoverage by hand if you introduce one):
//   - in main(), before the first mention of startHTTPServer (the first
//     listener): every call whose error is assigned to `err`
//     (`if err := f(...); err != nil`, `x, err := f(...)`, `x, err = f(...)`),
//     keyed by the called expression ("cfg.Validate", "runStartupValidation");
//   - in main(), before that point (closures excluded): a call to a function of this package whose
//     body ends the process (bootFatal's callers, log.Fatal*, os.Exit) without
//     returning an error to main (startPrivateCA is one);
//   - every bootRefusals entry, as "bootRefusals/<name>";
//   - every coreWiringSteps entry, as "coreWiringSteps/<function>".
//
// A refusal raised deeper than one of those (inside initializeCoreService's
// callees, say) is covered by the entry of the step that calls it.
package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/server/admin"
)

// bootSteps returns every boot step the rules above recognise.
func bootSteps(t testing.TB) []string {
	t.Helper()
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var mainDecl *ast.FuncDecl
	exiting := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Recv != nil || fd.Body == nil {
				continue
			}
			if fd.Name.Name == "main" && name == "main.go" {
				mainDecl = fd
			}
			if fd.Name.Name != "bootFatal" && endsTheProcess(fd.Body) {
				exiting[fd.Name.Name] = true
			}
		}
	}
	if mainDecl == nil {
		t.Fatal("main() not found in main.go")
	}

	cut := token.NoPos
	ast.Inspect(mainDecl.Body, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == "startHTTPServer" && cut == token.NoPos {
			cut = id.Pos()
		}
		return true
	})
	if cut == token.NoPos {
		t.Fatal("main() no longer mentions startHTTPServer: the ratchet cannot tell where the first listener starts")
	}

	set := map[string]bool{}
	ast.Inspect(mainDecl.Body, func(n ast.Node) bool {
		if n == nil || n.Pos() >= cut {
			return false
		}
		switch n := n.(type) {
		case *ast.FuncLit:
			return false // closures (flag.Func's parser, deferred cleanups) are not boot steps
		case *ast.AssignStmt:
			if len(n.Rhs) == 1 && len(n.Lhs) > 0 {
				if id, ok := n.Lhs[len(n.Lhs)-1].(*ast.Ident); ok && id.Name == "err" {
					if c, ok := n.Rhs[0].(*ast.CallExpr); ok && c.Pos() < cut {
						set[types.ExprString(c.Fun)] = true
					}
				}
			}
		case *ast.CallExpr:
			if id, ok := n.Fun.(*ast.Ident); ok && exiting[id.Name] {
				set[id.Name] = true
			}
		}
		return true
	})
	for _, r := range bootRefusals {
		set["bootRefusals/"+r.name] = true
	}
	for _, s := range coreWiringSteps {
		name := runtime.FuncForPC(reflect.ValueOf(s).Pointer()).Name()
		set["coreWiringSteps/"+name[strings.LastIndex(name, ".")+1:]] = true
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// endsTheProcess reports whether body calls bootFatal, log.Fatal* or os.Exit.
func endsTheProcess(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			switch fun := types.ExprString(c.Fun); {
			case fun == "bootFatal", fun == "os.Exit", strings.HasPrefix(fun, "log.Fatal"):
				found = true
			}
		}
		return !found
	})
	return found
}

// bootCoverageProblems compares the boot steps with the registry and the labels
// of the diagnose lines; each problem says what to do.
func bootCoverageProblems(steps []string, cov map[string]admin.BootStepCoverage, labels []string) []string {
	var out []string
	for _, s := range steps {
		if _, ok := cov[s]; !ok {
			out = append(out, fmt.Sprintf("boot step %q is not in admin.BootCoverage: add a check for it to `admin diagnose` (server/admin/diagnose_boot.go) or, when it cannot run read-only, a Skip entry saying why (server/admin/diagnose_coverage.go)", s))
		}
	}
	for key, c := range cov {
		if !slices.Contains(steps, key) {
			out = append(out, fmt.Sprintf("admin.BootCoverage has %q, which is no boot step any more: delete the entry", key))
			continue
		}
		set := 0
		for _, v := range []string{c.Check, c.Via, c.Skip} {
			if v != "" {
				set++
			}
		}
		switch {
		case set != 1:
			out = append(out, fmt.Sprintf("admin.BootCoverage[%q] must set exactly one of Check, Via, Skip", key))
		case c.Check != "" && !slices.Contains(labels, c.Check):
			out = append(out, fmt.Sprintf("admin.BootCoverage[%q] names the diagnose line %q, which does not exist (labels: %s)", key, c.Check, strings.Join(labels, ", ")))
		}
	}
	return out
}

func TestBootRefusalsAreCoveredByDiagnose(t *testing.T) {
	g := guardrules.Rollout(t)
	steps := bootSteps(t)
	// Non-vacuity, blocking: the scan must see the steps this ratchet exists for.
	for _, want := range []string{"enforceCleartextRule", "checkTransportTLSPosture", "runStartupValidation", "cfg.Validate", "initializeCoreService", "bootRefusals/scim", "coreWiringSteps/wireWebAuthn"} {
		if !slices.Contains(steps, want) {
			t.Fatalf("the scan no longer finds boot step %q (found %d steps): fix bootSteps before trusting this ratchet", want, len(steps))
		}
	}
	for _, p := range bootCoverageProblems(steps, admin.BootCoverage, admin.DiagnoseCheckLabels()) {
		g.Errorf("%s", p)
	}
}

// TestBootCoverageCheck_CatchesAPlantedStep proves the ratchet red: a refusal
// added to the boot sequence (or bootRefusals) that diagnose neither runs nor
// names is reported, and so is a stale or malformed registry entry. The green
// case is the real data.
func TestBootCoverageCheck_CatchesAPlantedStep(t *testing.T) {
	steps := bootSteps(t)
	labels := admin.DiagnoseCheckLabels()
	if got := bootCoverageProblems(steps, admin.BootCoverage, labels); len(got) != 0 {
		t.Fatalf("green case (main): %v", got)
	}

	planted := append(slices.Clone(steps), "bootRefusals/a new refusal")
	got := bootCoverageProblems(planted, admin.BootCoverage, labels)
	if len(got) != 1 || !strings.Contains(got[0], "bootRefusals/a new refusal") {
		t.Fatalf("a planted bootRefusals entry must be reported once, got %v", got)
	}
	planted = append(slices.Clone(steps), "enforceNewThing")
	if got := bootCoverageProblems(planted, admin.BootCoverage, labels); len(got) != 1 || !strings.Contains(got[0], "enforceNewThing") {
		t.Fatalf("a planted call in main() must be reported once, got %v", got)
	}

	cov := map[string]admin.BootStepCoverage{}
	for k, v := range admin.BootCoverage {
		cov[k] = v
	}
	cov["gone"] = admin.BootStepCoverage{Skip: "x"}
	cov["cfg.Validate"] = admin.BootStepCoverage{Check: "no such line"}
	cov["enforceCleartextRule"] = admin.BootStepCoverage{}
	got = bootCoverageProblems(steps, cov, labels)
	if len(got) != 3 {
		t.Fatalf("a stale entry, an unknown label and an empty entry must each be reported, got %v", got)
	}
}

// TestBootSteps_Scan guards the scan itself against silently seeing less: the
// exiting-function rule must find startPrivateCA-like calls (checked on a
// synthetic file, since the real set changes).
func TestBootSteps_ExitingFunctionRule(t *testing.T) {
	src := `package main
func a() { log.Fatalf("x") }
func b() { bootFatal(nil) }
func c() { os.Exit(1) }
func d() { _ = 1 }
`
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, d := range f.Decls {
		fd := d.(*ast.FuncDecl)
		if endsTheProcess(fd.Body) {
			got = append(got, fd.Name.Name)
		}
	}
	if !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Fatalf("endsTheProcess: got %v", got)
	}
	_ = os.Stdout
}
