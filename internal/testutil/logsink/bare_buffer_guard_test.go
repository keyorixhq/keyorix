// bare_buffer_guard_test.go keeps new tests from capturing the process-wide
// logger into an unlocked buffer in a file that starts goroutines
// (REVIEW-6286-DEEP-6).
//
// log.SetOutput(&buf) with a bare bytes.Buffer or strings.Builder races as soon as
// anything else logs while the test reads or resets the buffer: a server, a
// delivery worker or a timer callback writes from its own goroutine, and the
// test's buf.String() reads the same bytes without a lock (#4501 fixed one such
// capture in server/admin; logsink.Sink is the shared locked replacement).
//
// What it recognises, with go/ast in every *_test.go file that imports "log":
// a call <log>.SetOutput(x) where x is &v, v, &bytes.Buffer{}, new(bytes.Buffer)
// (or strings.Builder) and v is declared in the same function (var, :=, a
// parameter or field of that type) or at package level of the same file, AND
// either the function or the file contains a go statement, or the function calls
// a constructor that starts goroutines on its own (httptest.NewServer and
// friends, time.AfterFunc, Serve/ListenAndServe).
//
// What it does not see: a bare buffer reached through a helper in another file
// or package, a buffer wrapped in a type that is not locked (any other writer is
// "not bare" here), a goroutine started by code the test merely calls, and a
// capture through an alias of the log package other than the file's own import
// name. A file that does not parse is reported, not skipped.
//
// Completeness of the scan was established by listing every log.SetOutput call in
// every *_test.go file, classifying each argument (bare, other local, call,
// selector, unresolved) and reading every class that was not "bare".
//
// Rollout: report-only (docs/guard-rollout.d/TestNoBareBufferLogCaptureWithGoroutines.tsv).
package logsink

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

var guardSkipDirs = map[string]bool{".git": true, "node_modules": true, ".scratch": true, ".gopath": true, "vendor": true, "testdata": true}

func isBareBufferType(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.StarExpr:
		return isBareBufferType(x.X)
	case *ast.SelectorExpr:
		id, ok := x.X.(*ast.Ident)
		return ok && ((id.Name == "bytes" && x.Sel.Name == "Buffer") || (id.Name == "strings" && x.Sel.Name == "Builder"))
	}
	return false
}

// isBareBufferValue: an expression that constructs a bare buffer.
func isBareBufferValue(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.UnaryExpr:
		return x.Op == token.AND && isBareBufferValue(x.X)
	case *ast.CompositeLit:
		return isBareBufferType(x.Type)
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "new" && len(x.Args) == 1 {
			return isBareBufferType(x.Args[0])
		}
	}
	return false
}

// bareDecls records, for the names declared under n, whether each is a bare buffer.
func bareDecls(n ast.Node, bare, other map[string]bool) {
	switch x := n.(type) {
	case *ast.ValueSpec:
		for i, nm := range x.Names {
			switch {
			case x.Type != nil && isBareBufferType(x.Type):
				bare[nm.Name] = true
			case i < len(x.Values) && isBareBufferValue(x.Values[i]):
				bare[nm.Name] = true
			default:
				other[nm.Name] = true
			}
		}
	case *ast.AssignStmt:
		if x.Tok != token.DEFINE && x.Tok != token.ASSIGN {
			return
		}
		for i, l := range x.Lhs {
			id, ok := l.(*ast.Ident)
			if !ok || i >= len(x.Rhs) {
				continue
			}
			if isBareBufferValue(x.Rhs[i]) {
				bare[id.Name] = true
			} else if x.Tok == token.DEFINE {
				other[id.Name] = true
			}
		}
	case *ast.Field:
		for _, nm := range x.Names {
			if isBareBufferType(x.Type) {
				bare[nm.Name] = true
			} else {
				other[nm.Name] = true
			}
		}
	}
}

// goStartingCalls are selector names whose call starts a goroutine the caller
// does not write a go statement for.
var goStartingCalls = map[string]bool{
	"NewServer": true, "NewTLSServer": true, "NewUnstartedServer": true,
	"AfterFunc": true, "Serve": true, "ListenAndServe": true, "ServeTLS": true,
}

// bareBufferCaptures returns "file:line func" for every log.SetOutput of a bare
// buffer in a function or file that starts goroutines. filename is only used in
// the result and in parse errors.
func bareBufferCaptures(filename string, src []byte) ([]string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, 0)
	if err != nil {
		return nil, err
	}
	logName := ""
	for _, im := range f.Imports {
		if v, _ := strconv.Unquote(im.Path.Value); v == "log" {
			logName = "log"
			if im.Name != nil {
				logName = im.Name.Name
			}
		}
	}
	if logName == "" || logName == "_" || logName == "." {
		return nil, nil
	}
	fileGo := false
	pkgBare, pkgOther := map[string]bool{}, map[string]bool{}
	for _, d := range f.Decls {
		if gd, ok := d.(*ast.GenDecl); ok {
			for _, s := range gd.Specs {
				bareDecls(s, pkgBare, pkgOther)
			}
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		if _, ok := n.(*ast.GoStmt); ok {
			fileGo = true
		}
		return true
	})
	var out []string
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		bare, other := map[string]bool{}, map[string]bool{}
		fnGo := false
		ast.Inspect(fd, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.GoStmt:
				fnGo = true
			case *ast.CallExpr:
				if s, ok := x.Fun.(*ast.SelectorExpr); ok && goStartingCalls[s.Sel.Name] {
					fnGo = true
				}
			}
			bareDecls(n, bare, other)
			return true
		})
		isBare := func(name string) bool {
			if bare[name] {
				return true
			}
			return !other[name] && pkgBare[name]
		}
		ast.Inspect(fd, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 1 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "SetOutput" {
				return true
			}
			if pk, ok := sel.X.(*ast.Ident); !ok || pk.Name != logName {
				return true
			}
			arg, hit := call.Args[0], false
			if u, ok := arg.(*ast.UnaryExpr); ok && u.Op == token.AND {
				if id, ok := u.X.(*ast.Ident); ok {
					hit = isBare(id.Name)
				}
			}
			if id, ok := arg.(*ast.Ident); ok {
				hit = isBare(id.Name)
			}
			if isBareBufferValue(arg) {
				hit = true
			}
			if hit && (fnGo || fileGo) {
				out = append(out, fmt.Sprintf("%s:%d %s", filename, fset.Position(call.Pos()).Line, fd.Name.Name))
			}
			return true
		})
	}
	return out, nil
}

// bareBufferCapturesUnder walks root and returns the captures (repo-relative,
// slash-separated paths) and the files that did not parse.
func bareBufferCapturesUnder(root string) (found, unparsable []string, err error) {
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if guardSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path) // #nosec G304 -- walks the repository
		if err != nil {
			return err
		}
		if !strings.Contains(string(src), "SetOutput") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		hits, perr := bareBufferCaptures(rel, src)
		if perr != nil {
			unparsable = append(unparsable, rel)
			return nil
		}
		found = append(found, hits...)
		return nil
	})
	slices.Sort(found)
	slices.Sort(unparsable)
	return found, unparsable, err
}

func guardRepoRoot(t testing.TB) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if b, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil && strings.Contains(string(b), "module github.com/keyorixhq/keyorix\n") {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("root go.mod (module github.com/keyorixhq/keyorix) not found above the test's directory")
		}
		dir = parent
	}
}

// TestNoBareBufferLogCaptureWithGoroutines is the guard: a test that points the
// process-wide logger at a bare buffer in a file or function that starts
// goroutines is reported. Use logsink.Sink instead.
func TestNoBareBufferLogCaptureWithGoroutines(t *testing.T) {
	g := guardrules.Rollout(t)
	found, unparsable, err := bareBufferCapturesUnder(guardRepoRoot(t))
	if err != nil {
		t.Fatalf("walk repository: %v", err)
	}
	for _, p := range unparsable {
		g.Errorf("%s calls SetOutput but does not parse; the guard cannot tell whether it captures into a bare buffer", p)
	}
	if len(found) > 0 {
		g.Errorf("log.SetOutput into a bare bytes.Buffer / strings.Builder where goroutines run; "+
			"declare `var buf logsink.Sink` (internal/testutil/logsink) so a concurrent log write and the test's read are locked:\n  %s",
			strings.Join(found, "\n  "))
	}
}

// TestBareBufferScan_CalibratedBothWays plants the shapes the guard must flag
// (red) and the ones it must not (green); without this the guard could pass
// because the scan finds nothing.
func TestBareBufferScan_CalibratedBothWays(t *testing.T) {
	root := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	hdr := "package a\n\nimport (\n\t\"bytes\"\n\t\"log\"\n\t\"strings\"\n\t\"testing\"\n\n\t\"github.com/keyorixhq/keyorix/internal/testutil/logsink\"\n)\n\nvar _ = strings.Builder{}\nvar _ bytes.Buffer\nvar _ logsink.Sink\n\n"
	// red: bare capture, goroutine in the same function
	write("a/red_var_test.go", hdr+"func TestA(t *testing.T) {\n\tvar buf bytes.Buffer\n\tlog.SetOutput(&buf)\n\tgo func() { log.Print(\"x\") }()\n}\n")
	// red: new(bytes.Buffer) captured by value pointer, goroutine elsewhere in the file
	write("a/red_new_test.go", hdr+"func TestA(t *testing.T) {\n\tb := new(bytes.Buffer)\n\tlog.SetOutput(b)\n}\n\nfunc helper() { go func() {}() }\n")
	// red: strings.Builder literal passed directly, httptest server in the function
	write("a/red_literal_test.go", hdr+"func TestA(t *testing.T) {\n\tsrv := httptest.NewServer(nil)\n\tdefer srv.Close()\n\tlog.SetOutput(&strings.Builder{})\n}\n")
	// red: package-level bare buffer
	write("a/red_pkgvar_test.go", hdr+"var shared bytes.Buffer\n\nfunc TestA(t *testing.T) {\n\tlog.SetOutput(&shared)\n\tgo func() {}()\n}\n")
	// green: the locked sink
	write("a/green_sink_test.go", hdr+"func TestA(t *testing.T) {\n\tvar buf logsink.Sink\n\tlog.SetOutput(&buf)\n\tgo func() {}()\n}\n")
	// green: bare buffer, no goroutine anywhere in the file
	write("a/green_nogo_test.go", hdr+"func TestA(t *testing.T) {\n\tvar buf bytes.Buffer\n\tlog.SetOutput(&buf)\n}\n")
	// green: a local named like the package-level bare buffer but of another type
	write("a/green_shadow_test.go", hdr+"var shared bytes.Buffer\n\nfunc TestA(t *testing.T) {\n\tvar shared logsink.Sink\n\tlog.SetOutput(&shared)\n\tgo func() {}()\n}\n")
	// green: restoring the logger is not a capture
	write("a/green_restore_test.go", hdr+"func TestA(t *testing.T) {\n\tlog.SetOutput(os.Stderr)\n\tgo func() {}()\n}\n")
	// green: testdata is not scanned
	write("a/testdata/fixture_test.go", hdr+"func TestA(t *testing.T) {\n\tvar buf bytes.Buffer\n\tlog.SetOutput(&buf)\n\tgo func() {}()\n}\n")
	write("a/broken_test.go", "package a\n\nimport \"log\"\n\nfunc TestA() { log.SetOutput(\n")

	found, unparsable, err := bareBufferCapturesUnder(root)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, f := range found {
		files = append(files, f[:strings.Index(f, ":")])
	}
	want := []string{"a/red_literal_test.go", "a/red_new_test.go", "a/red_pkgvar_test.go", "a/red_var_test.go"}
	if !slices.Equal(files, want) {
		t.Fatalf("flagged %v, want exactly %v (planted bare captures; not the Sink, the no-goroutine file, the shadowed name, the restore or testdata)", files, want)
	}
	if want := []string{"a/broken_test.go"}; !slices.Equal(unparsable, want) {
		t.Fatalf("unparsable = %v, want %v", unparsable, want)
	}
}
