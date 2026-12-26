package apiclient

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// transportViolations reports every place in f that builds an HTTP client or sets a
// transport without hardenedTransport: an http.Client composite literal whose Transport is
// missing or is not a hardenedTransport(...) call, an assignment to a .Transport field whose
// value is not such a call, and the net/http shortcuts that use http.DefaultClient
// (Get, Post, Head, PostForm, DefaultClient itself).
//
// It is the condition behind "every client this CLI builds reports the server's API
// version": cli/internal/clientguard already forces every command through newAPIClient, and
// newAPIClient only uses the constructors in this package, so if nothing here can build a
// client or transport outside hardenedTransport, every request goes through the signal.
// Not covered: the TLS-only handshakes (tls.Dialer in ca_fingerprint.go and tlsinspect.go)
// send no HTTP request and so carry no API answer; reflection and unsafe.
func transportViolations(fset *token.FileSet, f *ast.File) []string {
	httpName := ""
	for _, imp := range f.Imports {
		if imp.Path.Value == `"net/http"` {
			httpName = "http"
			if imp.Name != nil {
				httpName = imp.Name.Name
			}
		}
	}
	if httpName == "" {
		return nil
	}
	isHTTP := func(e ast.Expr, names ...string) bool {
		sel, ok := e.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok || id.Name != httpName {
			return false
		}
		return slices.Contains(names, sel.Sel.Name)
	}
	isHardened := func(e ast.Expr) bool {
		call, ok := e.(*ast.CallExpr)
		if !ok {
			return false
		}
		id, ok := call.Fun.(*ast.Ident)
		return ok && id.Name == "hardenedTransport"
	}
	var out []string
	report := func(n ast.Node, what string) {
		out = append(out, fset.Position(n.Pos()).String()+": "+what)
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CompositeLit:
			if !isHTTP(n.Type, "Client") {
				return true
			}
			ok := false
			for _, el := range n.Elts {
				if kv, isKV := el.(*ast.KeyValueExpr); isKV {
					if k, isID := kv.Key.(*ast.Ident); isID && k.Name == "Transport" {
						ok = isHardened(kv.Value)
					}
				}
			}
			if !ok {
				report(n, "http.Client without Transport: hardenedTransport(...)")
			}
		case *ast.AssignStmt:
			for i, lhs := range n.Lhs {
				if sel, isSel := lhs.(*ast.SelectorExpr); isSel && sel.Sel.Name == "Transport" {
					if i >= len(n.Rhs) || !isHardened(n.Rhs[i]) {
						report(n, "Transport assigned without hardenedTransport(...)")
					}
				}
			}
		case *ast.SelectorExpr:
			if isHTTP(n, "Get", "Post", "Head", "PostForm", "DefaultClient") {
				report(n, "net/http shortcut on http.DefaultClient")
			}
		}
		return true
	})
	return out
}

// TestEveryHTTPClientUsesHardenedTransport walks every non-test, non-generated file of this
// package (the only place the CLI builds HTTP clients, by cli/internal/clientguard) and
// fails on a client or transport built outside hardenedTransport.
func TestEveryHTTPClientUsesHardenedTransport(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	scanned := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") || strings.HasSuffix(name, ".gen.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		scanned++
		for _, v := range transportViolations(fset, f) {
			t.Errorf("%s", v)
		}
	}
	if scanned < 5 {
		t.Fatalf("scanned only %d files: the walk is not looking at this package", scanned)
	}
}

// TestTransportViolationsCatchesEachShape is the calibration half: red on each planted
// bypass, green on the allowed forms.
func TestTransportViolationsCatchesEachShape(t *testing.T) {
	cases := []struct {
		name    string
		src     string
		wantHit bool
	}{
		{"bare client", `package p; import "net/http"; var _ = &http.Client{}`, true},
		{"client with own transport", `package p; import "net/http"; var _ = &http.Client{Transport: http.DefaultTransport}`, true},
		{"aliased client", `package p; import h "net/http"; var _ = h.Client{Timeout: 1}`, true},
		{"transport reassigned", `package p; import "net/http"; func f(c *http.Client, rt http.RoundTripper) { c.Transport = &cappingTransport{base: rt} }`, true},
		{"default client shortcut", `package p; import "net/http"; func f() { http.Get("u") }`, true},
		{"default client", `package p; import "net/http"; var _ = http.DefaultClient`, true},

		{"hardened literal", `package p; import "net/http"; var _ = &http.Client{Transport: hardenedTransport(http.DefaultTransport)}`, false},
		{"hardened assignment", `package p; import "net/http"; func f(c *http.Client, rt http.RoundTripper) { c.Transport = hardenedTransport(rt) }`, false},
		{"no net/http", `package p; type T struct{ Transport int }; func f(t *T) { t.Transport = 1 }`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "x.go", tc.src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			got := transportViolations(fset, f)
			if tc.wantHit != (len(got) > 0) {
				t.Fatalf("wantHit=%v, got %v", tc.wantHit, got)
			}
		})
	}
}
