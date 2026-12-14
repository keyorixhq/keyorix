package guards

import (
	"bufio"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The e2e harness talks to servers it started itself, and a server that died
// or wedged mid-request must surface as an error, not as a run that hangs until
// the CI job is killed (#5302: http.DefaultClient has no timeout). This guard
// parses every Go file under the roots below, whatever its build tags, and
// reports:
//
//   - any use of http.DefaultClient;
//   - a call of the package-level http.Get, http.Head, http.Post, http.PostForm
//     (they go through http.DefaultClient);
//   - an http.Client composite literal without a Timeout field.
//
// The fix is a package-level client with a Timeout (see restClient in
// scripts/e2e/mp1, journeyClient in scripts/e2e/journeys). A deliberate
// exception is a one-row .tsv file in http-timeout-allowlist.d/.
//
// What it does not see: a client built through a function or copied from
// another value, a Timeout set after construction (assign it in the literal),
// a request context without a deadline. It checks the shapes that exist in the
// tree today, so a new shape must be added to httpTimeoutViolations with a
// calibration case.

// guardRoots are the directories (relative to the repo root) holding e2e and
// test-helper code that drives live servers.
var guardRoots = []string{"scripts/e2e", "scripts/vault-migration-testbed"}

const allowlistFile = "http-timeout-allowlist.d"

// finding is one offending construct. kind is the allowlist key: it names the
// construct, not the line, so an allowlist row survives edits to the file.
type finding struct {
	file string // slash-separated, relative to the repo root
	line int
	kind string // "http.DefaultClient", "http.Get", "http.Client{} without Timeout"
}

func httpTimeoutViolations(fset *token.FileSet, f *ast.File, rel string) []finding {
	var httpName string
	for _, imp := range f.Imports {
		if strings.Trim(imp.Path.Value, `"`) != "net/http" {
			continue
		}
		httpName = "http"
		if imp.Name != nil {
			httpName = imp.Name.Name
		}
	}
	if httpName == "" || httpName == "_" || httpName == "." {
		return nil
	}
	isHTTP := func(e ast.Expr) bool {
		id, ok := e.(*ast.Ident)
		return ok && id.Name == httpName && id.Obj == nil
	}
	var out []finding
	add := func(p token.Pos, kind string) {
		out = append(out, finding{file: rel, line: fset.Position(p).Line, kind: kind})
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if !isHTTP(x.X) {
				return true
			}
			switch x.Sel.Name {
			case "DefaultClient":
				add(x.Pos(), "http.DefaultClient")
			case "Get", "Head", "Post", "PostForm":
				// a selector on the package, whether called or passed as a value
				add(x.Pos(), "http."+x.Sel.Name)
			}
		case *ast.CompositeLit:
			sel, ok := x.Type.(*ast.SelectorExpr)
			if !ok || !isHTTP(sel.X) || sel.Sel.Name != "Client" {
				return true
			}
			for _, el := range x.Elts {
				if kv, ok := el.(*ast.KeyValueExpr); ok {
					if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Timeout" {
						return true
					}
				}
			}
			add(x.Pos(), "http.Client{} without Timeout")
		}
		return true
	})
	return out
}

// loadAllowlist reads every *.tsv fragment in the directory dir: each holds
// file<TAB>kind<TAB>reason rows ('#' lines and blanks are skipped). A row without
// a reason is an error: the reason column is the point. One file per exception
// keeps two PRs from editing the same list (see single_file_allowlist_guard_test.go).
func loadAllowlist(t *testing.T, dir string) map[[2]string]string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read allowlist dir: %v", err)
	}
	rows := map[[2]string]string{}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".tsv") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		fh, err := os.Open(path) // #nosec G304 -- fixed in-repo directory
		if err != nil {
			t.Fatalf("open allowlist: %v", err)
		}
		sc := bufio.NewScanner(fh)
		for ln := 1; sc.Scan(); ln++ {
			line := strings.TrimRight(sc.Text(), "\r")
			if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
				continue
			}
			cols := strings.Split(line, "\t")
			if len(cols) != 3 || slices.Contains(cols, "") || strings.TrimSpace(cols[2]) == "" {
				t.Fatalf("%s:%d: want file<TAB>kind<TAB>reason, all non-empty, got %q", path, ln, line)
			}
			key := [2]string{cols[0], cols[1]}
			if _, dup := rows[key]; dup {
				t.Fatalf("%s:%d: duplicate row %v", path, ln, key)
			}
			rows[key] = cols[2]
		}
		if err := sc.Err(); err != nil {
			t.Fatalf("read allowlist: %v", err)
		}
		_ = fh.Close()
	}
	return rows
}

func scanRoots(t *testing.T, repo string) []finding {
	t.Helper()
	var all []finding
	files := 0
	for _, root := range guardRoots {
		err := filepath.WalkDir(filepath.Join(repo, root), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if n := d.Name(); n == "node_modules" || n == "testdata" || n == ".scratch" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(p, ".go") {
				return nil
			}
			fset := token.NewFileSet()
			f, perr := parser.ParseFile(fset, p, nil, 0) // object resolution on: isHTTP tells the package from a shadowing local
			if perr != nil {
				t.Errorf("parse %s: %v", p, perr)
				return nil
			}
			rel, _ := filepath.Rel(repo, p)
			files++
			all = append(all, httpTimeoutViolations(fset, f, filepath.ToSlash(rel))...)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
	if files < 50 {
		t.Fatalf("only %d Go files scanned under %v: the roots moved and the guard is vacuous", files, guardRoots)
	}
	return all
}

func TestE2EHTTPCallsHaveATimeout(t *testing.T) {
	allow := loadAllowlist(t, allowlistFile)
	used := map[[2]string]bool{}
	for _, f := range scanRoots(t, "../../..") {
		key := [2]string{f.file, f.kind}
		if _, ok := allow[key]; ok {
			used[key] = true
			continue
		}
		t.Errorf("%s:%d: %s has no timeout: a dead server would hang the run. Use a package-level *http.Client{Timeout: ...} (see restClient in scripts/e2e/mp1) or add a reasoned one-row .tsv file under scripts/e2e/guards/%s/", f.file, f.line, f.kind, allowlistFile)
	}
	for key := range allow {
		if !used[key] {
			t.Errorf("stale allowlist row %v matches nothing: delete it", key)
		}
	}
}

// Calibration: green on the bounded shapes, red on every unbounded one, so the
// guard is known to see what it claims to see.
func TestHTTPTimeoutViolations_Calibration(t *testing.T) {
	const bad = `package x

import "net/http"

func a() { _, _ = http.Get("u") }
func b() { _, _ = http.Post("u", "t", nil) }
func c() { _, _ = http.PostForm("u", nil) }
func d() { _, _ = http.Head("u") }
func e() { _, _ = http.DefaultClient.Do(nil) }
func f() *http.Client { return &http.Client{} }
func g() *http.Client { return &http.Client{Jar: nil} }
`
	const good = `package x

import (
	"net/http"
	"time"
)

var c = &http.Client{Timeout: time.Second}

func a() { _, _ = c.Get("u") }
func b() *http.Client { return &http.Client{Jar: nil, Timeout: time.Second} }
func get() {}
func d() { http := struct{ Get func() }{}; http.Get() }
`
	const aliased = `package x

import h "net/http"

func a() { _, _ = h.Get("u") }
`
	count := func(src string) []finding {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "x.go", src, 0)
		if err != nil {
			t.Fatal(err)
		}
		return httpTimeoutViolations(fset, f, "x.go")
	}
	if got := count(bad); len(got) != 7 {
		t.Errorf("bad sample: want 7 findings, got %d: %+v", len(got), got)
	}
	if got := count(good); len(got) != 0 {
		t.Errorf("good sample: want 0 findings, got %+v", got)
	}
	if got := count(aliased); len(got) != 1 {
		t.Errorf("aliased import: want 1 finding, got %+v", got)
	}
}
