package webauthnrp

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestEveryVerifyingCeremonyChecksTheOrigin fails when a method of
// relyingParty calls a library method that verifies a ceremony response (every
// r.rp.X call other than BeginX) without calling checkOrigin after it in the
// same function. This package is the only production code that drives the
// library's ceremonies (internal/core reaches them through
// ports.WebAuthnRelyingParty), so a new ceremony path that skips the strict
// origin match fails here.
//
// It reads the package's non-test files, so a method in a new file is covered.
// It does not follow a call into a helper: the check must sit in the method
// itself, which is how all three ceremonies are written.
func TestEveryVerifyingCeremonyChecksTheOrigin(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var verifying []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			var libCalls []*ast.CallExpr
			var lastCheck token.Pos
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch fun := call.Fun.(type) {
				case *ast.Ident:
					if fun.Name == "checkOrigin" && call.Pos() > lastCheck {
						lastCheck = call.Pos()
					}
				case *ast.SelectorExpr:
					if inner, ok := fun.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "rp" && !strings.HasPrefix(fun.Sel.Name, "Begin") {
						libCalls = append(libCalls, call)
					}
				}
				return true
			})
			for _, c := range libCalls {
				name := fn.Name.Name + " -> " + c.Fun.(*ast.SelectorExpr).Sel.Name
				verifying = append(verifying, name)
				if lastCheck < c.End() {
					t.Errorf("%s (%s): the verifying call is not followed by checkOrigin; every ceremony must end with the strict origin match", name, fset.Position(c.Pos()))
				}
			}
		}
	}
	slices.Sort(verifying)
	want := []string{
		"FinishRegistration -> CreateCredential",
		"ValidateLogin -> ValidateLogin",
		"ValidatePasskeyLogin -> ValidatePasskeyLogin",
	}
	// The guard must see the three ceremonies it exists for, or it checks nothing.
	for _, w := range want {
		if !slices.Contains(verifying, w) {
			t.Errorf("guard did not find %q; found %q", w, verifying)
		}
	}
}
