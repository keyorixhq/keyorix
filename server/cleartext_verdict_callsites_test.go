// cleartext_verdict_callsites_test.go -- DIAGNOSE-BOOT-PARITY-1 item 2: start-up,
// `admin validate --posture` and `admin diagnose` judge ADR-126 2.7's listener
// rules through ONE function, servercert.JudgeCleartextRule. This fails when a
// call site stops calling it, or calls the rule's parts directly (a second
// path that can drift from the other two).
//
// It recognises the call form `servercert.<Name>(...)` in the parsed file (the
// package is imported under its own name in all three); a call through an
// alias import would not be seen, which is why the test also requires the
// import path itself.
package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"testing"
)

func servercertCalls(t *testing.T, path string) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	imports := false
	for _, im := range f.Imports {
		if im.Path.Value == `"github.com/keyorixhq/keyorix/internal/servercert"` && im.Name == nil {
			imports = true
		}
	}
	if !imports {
		t.Fatalf("%s no longer imports internal/servercert under its own name", path)
	}
	var calls []string
	ast.Inspect(f, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if sel, ok := c.Fun.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "servercert" {
					calls = append(calls, sel.Sel.Name)
				}
			}
		}
		return true
	})
	return calls
}

func TestCleartextVerdict_EveryCallSiteUsesJudge(t *testing.T) {
	// The parts JudgeCleartextRule is built from: calling one directly from a
	// call site is a second path.
	parts := []string{"CleartextRuleError", "CleartextOnNetwork", "LoopbackNamesOnNetwork", "CleartextGraceOpen"}
	for _, site := range []string{
		"cleartext_rule.go",                   // start-up
		filepath.Join("admin", "posture.go"),  // admin validate --posture
		filepath.Join("admin", "diagnose.go"), // admin diagnose
	} {
		calls := servercertCalls(t, site)
		if !slices.Contains(calls, "JudgeCleartextRule") {
			t.Errorf("%s does not call servercert.JudgeCleartextRule: start-up, posture and diagnose must judge the cleartext rule through the one function", site)
		}
		for _, p := range parts {
			if slices.Contains(calls, p) {
				t.Errorf("%s calls servercert.%s directly: go through servercert.JudgeCleartextRule so the three call sites cannot drift", site, p)
			}
		}
	}
}
