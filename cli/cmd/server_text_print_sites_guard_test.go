package cmd

// Static guard for INV-CLI-error-text-never-holds-configured-token. A server's error "message" is
// free text, and a gateway may repeat the Authorization header in it. Text built from it must go
// through serverText (client.go), or redactToken with the token the command resolved, so the
// configured token is replaced by "[redacted]". Patching the two sites #5946 first found left a
// third (doctor's auth check); this test is what stops the next one.
//
// What it checks: in every non-test .go file of this package, a call to
// cliout.SanitizeForTerminal whose argument is a selector ending in .Message (eb.Message,
// env.Message, ...), the shape every unredacted print of a server message had. The match is on
// the syntax tree, so comments and strings never trip it.
//
// What it does not check: server text that reaches the terminal by another route (a message
// copied to a variable first, a different sanitiser, a field not called Message). A new shape
// needs a new rule here; the hostile-server oracle (TestHostileMatrix, echo-token) covers the
// commands it drives end to end.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// serverMessageNoTokenSites lists the files that may print a sanitised server message without
// redacting the token, each because the request it answers carries no configured token.
var serverMessageNoTokenSites = map[string]string{
	"login.go":      "the message at login.go:unrecognizedLoginResponseError answers the login request, built with newAPIClient(serverURL, \"\"): no Authorization header, so the reply cannot repeat a configured token",
	"systeminit.go": "the request is built with newAPIClient(server, \"\"): the configured token is not sent, so the reply cannot repeat it",
}

// unredactedServerMessagePrints returns "file:line: SanitizeForTerminal(x.Message)" for every
// offending call in src.
func unredactedServerMessagePrints(filename string, src any) ([]string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var hits []string
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return true
		}
		fn, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || fn.Sel.Name != "SanitizeForTerminal" {
			return true
		}
		if pkg, ok := fn.X.(*ast.Ident); !ok || pkg.Name != "cliout" {
			return true
		}
		arg, ok := call.Args[0].(*ast.SelectorExpr)
		if !ok || arg.Sel.Name != "Message" {
			return true
		}
		hits = append(hits, fset.Position(call.Pos()).String()+": SanitizeForTerminal(...Message)")
		return true
	})
	return hits, nil
}

func TestServerMessagePrintSitesUseServerText(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var bad []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		if _, ok := serverMessageNoTokenSites[f]; ok {
			continue
		}
		hits, err := unredactedServerMessagePrints(f, nil)
		if err != nil {
			t.Fatalf("parse %s: %v", f, err)
		}
		bad = append(bad, hits...)
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Fatalf("server message printed without redacting the configured token; use serverText(msg) "+
			"(or serverTextFor with the command's token), or add the file to serverMessageNoTokenSites with a reason:\n%s",
			strings.Join(bad, "\n"))
	}
}

// TestServerMessageGuardSeesTheLeakShapes keeps the guard honest: it must flag the shapes the
// real leaks had and pass the redacted form.
func TestServerMessageGuardSeesTheLeakShapes(t *testing.T) {
	const bad = `package cmd
func f() {
	_ = cliout.SanitizeForTerminal(eb.Message)
	_ = cliout.SanitizeForTerminal(env.Message)
}`
	hits, err := unredactedServerMessagePrints("bad.go", bad)
	if err != nil || len(hits) != 2 {
		t.Fatalf("hits = %v, err = %v; want 2 hits", hits, err)
	}
	const good = `package cmd
func f() {
	_ = serverText(eb.Message)
	_ = cliout.SanitizeForTerminal(who.Username)
}`
	hits, err = unredactedServerMessagePrints("good.go", good)
	if err != nil || len(hits) != 0 {
		t.Fatalf("hits = %v, err = %v; want none", hits, err)
	}
}

func TestServerMessageNoTokenSitesAreNeeded(t *testing.T) {
	for f, reason := range serverMessageNoTokenSites {
		if strings.TrimSpace(reason) == "" {
			t.Errorf("%s: allowlist entry has no reason", f)
		}
		hits, err := unredactedServerMessagePrints(f, nil)
		if err != nil {
			t.Fatalf("parse %s: %v", f, err)
		}
		if len(hits) == 0 {
			t.Errorf("%s: no longer prints a bare server message; remove it from serverMessageNoTokenSites", f)
		}
	}
}
