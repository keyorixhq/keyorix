package netutil

// The guard behind INV-NETUTIL-loopback-host-single-source: "may this URL or
// listener use plaintext because it is loopback" has one answer,
// IsLoopbackHost, and no package keeps its own copy (CORE-ARCH-B7-1 replaced
// eleven, with three different answers to LOCALHOST and 127.0.0.2).
//
// How copies are found:
//   - Every non-test .go file of the root module is parsed (build tags are
//     ignored). Nested modules (any directory below the root with its own go.mod:
//     cli/, operator/, migrate/, devtools/, fuzzkit/...) are skipped, because they
//     cannot import internal/netutil without depending on the root module; so are
//     testdata/, vendor/, node_modules/ and, at the root, web/, tmp/, .scratch/,
//     .claude/.
//   - A function with the signature func(string) bool is a copy when
//     (shape) its body holds the string literal "localhost" (any case) and either
//     calls a method named IsLoopback or holds the literal "127.0.0.1" or "::1"
//     (the net.ParseIP form and the literal-list form of every copy removed), or
//     (name) its name contains "loopback" and "host" (any case) and its body does
//     not call IsLoopbackHost. A thin wrapper that only adapts its input and then
//     calls netutil.IsLoopbackHost is not a copy.
//   - The allowlist is empty: there is no exemption row to add.
//
// What it does NOT catch: a copy with another signature (a func(string) error
// validator, a method), one that spells "localhost" without a literal, or a
// wrapper that calls IsLoopbackHost and also accepts more names. Those are
// review's job. The copy left in operator/internal/keyorix (a nested module) is
// outside the scan by the rule above.
//
// Rollout: report-only on its first day (docs/guard-rollout-contract.md,
// docs/guard-rollout.d/TestNoLocalLoopbackHostCopies.tsv).

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// canonicalLoopbackFile is the one file allowed to decide loopback-ness itself.
const canonicalLoopbackFile = "internal/netutil/loopback.go"

var loopbackHostName = regexp.MustCompile(`(?i)loopback.*host|host.*loopback`)

func TestNoLocalLoopbackHostCopies(t *testing.T) {
	g := guardrules.Rollout(t)
	copies, err := findLoopbackHostCopies(srcpath.RepoRoot())
	if err != nil {
		g.Fatalf("scan: %v", err)
	}
	for _, c := range copies {
		g.Errorf("%s: local loopback-host check; call netutil.IsLoopbackHost instead (INV-NETUTIL-loopback-host-single-source)", c)
	}
}

// TestNoLocalLoopbackHostCopies_FlagsPlantedCopies proves the scan red on each
// removed shape and green on a delegating wrapper, a test file and a nested module.
func TestNoLocalLoopbackHostCopies_FlagsPlantedCopies(t *testing.T) {
	root := t.TempDir()
	write := func(rel, src string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.com/x\n")
	write("a/ip.go", `package a
import "net"
func isLocal(host string) bool {
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}`)
	write("b/literals.go", `package b
func originOK(host string) bool {
	switch host {
	case "LocalHost", "127.0.0.1", "::1":
		return true
	}
	return false
}`)
	write("c/named.go", `package c
func isLoopbackHostname(h string) bool { return len(h) == 9 }`)
	write("d/wrapper.go", `package d
import (
	"strings"
	"github.com/keyorixhq/keyorix/internal/netutil"
)
func isLoopbackHost(h string) bool { return netutil.IsLoopbackHost(strings.Trim(h, "[]")) }`)
	write("e/copy_test.go", `package e
func isLoopbackHost(host string) bool { return host == "localhost" }`)
	write("nested/go.mod", "module example.com/nested\n")
	write("nested/n.go", `package nested
func isLoopbackHost(host string) bool { return host == "localhost" }`)
	write(canonicalLoopbackFile, `package netutil
import "net"
func IsLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}`)

	got, err := findLoopbackHostCopies(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a/ip.go:3 isLocal", "b/literals.go:2 originOK", "c/named.go:2 isLoopbackHostname"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("copies =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// findLoopbackHostCopies returns "file:line name" for every local loopback-host
// check under root, in walk order.
func findLoopbackHostCopies(root string) ([]string, error) {
	var out []string
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p == root {
				return nil
			}
			name := d.Name()
			switch {
			case name == ".git" || name == "node_modules" || name == "vendor" || name == "testdata":
				return filepath.SkipDir
			case filepath.Dir(p) == root && (name == "web" || name == "tmp" || name == ".scratch" || name == ".claude" ||
				strings.HasPrefix(name, ".redproof-") || strings.HasPrefix(name, ".gopath")):
				return filepath.SkipDir
			}
			if _, err := os.Stat(filepath.Join(p, "go.mod")); err == nil {
				return filepath.SkipDir // nested module
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Recv != nil || !isStringToBool(fn.Type) {
				continue
			}
			if rel == canonicalLoopbackFile && fn.Name.Name == "IsLoopbackHost" {
				continue
			}
			shape, delegates := inspectLoopbackBody(fn.Body)
			if shape || (loopbackHostName.MatchString(fn.Name.Name) && !delegates) {
				out = append(out, rel+":"+strconv.Itoa(fset.Position(fn.Pos()).Line)+" "+fn.Name.Name)
			}
		}
		return nil
	})
	return out, err
}

// isStringToBool reports whether ft is func(string) bool with one named or
// unnamed parameter.
func isStringToBool(ft *ast.FuncType) bool {
	if ft.Params == nil || len(ft.Params.List) != 1 || len(ft.Params.List[0].Names) > 1 ||
		ft.Results == nil || len(ft.Results.List) != 1 || len(ft.Results.List[0].Names) > 1 {
		return false
	}
	p, ok := ft.Params.List[0].Type.(*ast.Ident)
	r, ok2 := ft.Results.List[0].Type.(*ast.Ident)
	return ok && ok2 && p.Name == "string" && r.Name == "bool"
}

// inspectLoopbackBody reports whether body has the shape of a loopback-host
// check, and whether it calls IsLoopbackHost.
func inspectLoopbackBody(body *ast.BlockStmt) (shape, delegates bool) {
	var hasLocalhost, hasLoopbackTest bool
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BasicLit:
			if x.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(x.Value)
			if err != nil {
				return true
			}
			switch {
			case strings.EqualFold(s, "localhost"):
				hasLocalhost = true
			case s == "127.0.0.1" || s == "::1":
				hasLoopbackTest = true
			}
		case *ast.SelectorExpr:
			switch x.Sel.Name {
			case "IsLoopback":
				hasLoopbackTest = true
			case "IsLoopbackHost":
				delegates = true
			}
		case *ast.Ident:
			if x.Name == "IsLoopbackHost" {
				delegates = true
			}
		}
		return true
	})
	return hasLocalhost && hasLoopbackTest, delegates
}
