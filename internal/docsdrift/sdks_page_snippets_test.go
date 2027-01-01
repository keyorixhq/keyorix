package docsdrift

import (
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// sdksPageGoSnippet is the Go example the web console's SDKs & CLI page renders
// verbatim (sdksContent.ts imports it with ?raw).
const sdksPageGoSnippet = "web/src/pages/integrations/sdk-snippets/go.txt"

var (
	goGetModuleRe  = regexp.MustCompile(`(?m)^go get (\S+)$`)
	clientMethodRe = regexp.MustCompile(`\bclient\.([A-Z]\w*)\(`)
)

// TestSdksPageGoSnippetCompilesAndChecksErrors type-checks the page's Go snippet
// against the keyorix-sdks/go version this module requires (go.mod), so a method
// the SDK renamed or removed fails here and not in a developer's editor. Because a
// removed method can survive as a stub that only returns an error (GetSecret in
// v0.3.0 does), it also requires every `client.Method(` the snippet calls to appear
// in docs/sdks.md. And it checks that the snippet imports the module docs/sdks.md
// tells you to `go get`, and that it never drops an error: no error assigned to
// `_`, no call whose error result is discarded as a statement.
//
// It does not run the snippet (the PR that added it ran it against a server built
// from main) and does not check the Python, Node.js or Java snippets, which have no
// compiler in this module's CI; web/src/pages/integrations/__tests__/sdksPageGuard.test.tsx
// checks all four for passwords, plain http and KEYORIX_TOKEN.
func TestSdksPageGoSnippetCompilesAndChecksErrors(t *testing.T) {
	src := readDoc(t, sdksPageGoSnippet)
	doc := readDoc(t, "docs/sdks.md")
	m := goGetModuleRe.FindStringSubmatch(doc)
	if m == nil {
		t.Fatal("docs/sdks.md has no `go get <module>` line in a code block; this test reads the module path from it")
	}
	checkGoSnippet(t, sdksPageGoSnippet, src, m[1], doc)
}

// exportDataImporter returns an importer that reads compiled export data for the
// given packages and their dependencies, as the go command builds them for this
// module (one `go list -export`, served from the build cache after the first run).
func exportDataImporter(t testing.TB, fset *token.FileSet, paths []string) types.Importer {
	t.Helper()
	args := append([]string{"list", "-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}"}, paths...)
	cmd := exec.Command("go", args...)
	cmd.Dir = repoRoot(t)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go %s: %v", strings.Join(args, " "), err)
	}
	exports := map[string]string{}
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		if path, file, ok := strings.Cut(line, "\t"); ok && file != "" {
			exports[path] = file
		}
	}
	return importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		file, ok := exports[path]
		if !ok {
			return nil, fmt.Errorf("no export data for %q (is it in go.mod?)", path)
		}
		return os.Open(file) // #nosec G304 -- a path the go command reported
	})
}

func checkGoSnippet(t testing.TB, name, src, wantModule, doc string) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, 0)
	if err != nil {
		t.Fatalf("%s does not parse: %v", name, err)
	}

	imported := false
	for _, imp := range f.Imports {
		if p, _ := strconv.Unquote(imp.Path.Value); p == wantModule {
			imported = true
		}
	}
	if !imported {
		t.Errorf("%s does not import %s, the module docs/sdks.md installs", name, wantModule)
	}

	documented := map[string]bool{}
	for _, dm := range clientMethodRe.FindAllStringSubmatch(doc, -1) {
		documented[dm[1]] = true
	}
	for _, sm := range clientMethodRe.FindAllStringSubmatch(src, -1) {
		if !documented[sm[1]] {
			t.Errorf("%s calls client.%s, which docs/sdks.md does not show", name, sm[1])
		}
	}

	var paths []string
	for _, imp := range f.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		paths = append(paths, p)
	}
	slices.Sort(paths)
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}}
	conf := types.Config{Importer: exportDataImporter(t, fset, paths)}
	if _, err := conf.Check("main", fset, []*ast.File{f}, info); err != nil {
		t.Fatalf("%s does not compile against the keyorix-sdks/go version in go.mod: %v", name, err)
	}

	errType := types.Universe.Lookup("error").Type()
	results := func(call ast.Expr) []types.Type {
		tv, ok := info.Types[call]
		if !ok {
			return nil
		}
		if tuple, ok := tv.Type.(*types.Tuple); ok {
			out := make([]types.Type, tuple.Len())
			for i := range out {
				out[i] = tuple.At(i).Type()
			}
			return out
		}
		return []types.Type{tv.Type}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.AssignStmt:
			if len(s.Rhs) != 1 {
				return true
			}
			for i, res := range results(s.Rhs[0]) {
				if id, ok := s.Lhs[i].(*ast.Ident); ok && id.Name == "_" && types.Identical(res, errType) {
					t.Errorf("%s: %s assigns an error to _", name, fset.Position(s.Pos()))
				}
			}
		case *ast.ExprStmt:
			if _, ok := s.X.(*ast.CallExpr); ok {
				for _, res := range results(s.X) {
					if types.Identical(res, errType) {
						t.Errorf("%s: %s discards the error this call returns", name, fset.Position(s.Pos()))
					}
				}
			}
		}
		return true
	})
}

// sdksSnippetRecorder is the testing.TB checkGoSnippet reports to when a test wants to
// see what the guard says about a bad input instead of failing itself. Fatalf ends the
// goroutine the check runs in, as it would end a test.
type sdksSnippetRecorder struct {
	testing.TB
	msgs []string
}

func (r *sdksSnippetRecorder) Errorf(format string, args ...any) {
	r.msgs = append(r.msgs, fmt.Sprintf(format, args...))
}

func (r *sdksSnippetRecorder) Fatalf(format string, args ...any) {
	r.Errorf(format, args...)
	runtime.Goexit()
}

// sdksSnippetFixtureDir holds committed inputs for the guard above: good.txt is the
// page's snippet, which it must accept, and each other file is one way a snippet can go
// bad, which it must reject with the stated message. They are .txt so that no go tool
// picks them up as source.
const sdksSnippetFixtureDir = "internal/docsdrift/testdata/sdks_page_snippets_bad/"

// TestSdksPageGoSnippetGuardRejectsBadFixtures proves the guard is not vacuous: it runs
// the same checkGoSnippet on snippets that call a method the SDK does not have, drop or
// blank an error, or do not import the documented module, and requires the failure each
// one is built to cause. good.txt must produce none, so a red result cannot come from
// the harness itself.
func TestSdksPageGoSnippetGuardRejectsBadFixtures(t *testing.T) {
	doc := readDoc(t, "docs/sdks.md")
	m := goGetModuleRe.FindStringSubmatch(doc)
	if m == nil {
		t.Fatal("docs/sdks.md has no `go get <module>` line in a code block")
	}
	for _, tc := range []struct {
		file string
		want []string // every one must appear in some message; none for the control
	}{
		{"good.txt", nil},
		{"unknown_method.txt", []string{"calls client.FetchSecretNoSuchMethod, which docs/sdks.md does not show", "does not compile against the keyorix-sdks/go version in go.mod"}},
		{"blank_error.txt", []string{"assigns an error to _"}},
		{"dropped_error.txt", []string{"discards the error this call returns"}},
		{"wrong_module.txt", []string{"does not import " + m[1]}},
	} {
		t.Run(tc.file, func(t *testing.T) {
			rec := &sdksSnippetRecorder{TB: t}
			done := make(chan struct{})
			go func() {
				defer close(done)
				checkGoSnippet(rec, tc.file, readDoc(t, sdksSnippetFixtureDir+tc.file), m[1], doc)
			}()
			<-done
			if len(tc.want) == 0 {
				if len(rec.msgs) != 0 {
					t.Fatalf("the guard rejected the good snippet: %q", rec.msgs)
				}
				return
			}
			for _, want := range tc.want {
				if !slices.ContainsFunc(rec.msgs, func(msg string) bool { return strings.Contains(msg, want) }) {
					t.Errorf("the guard did not report %q for %s; it said %q", want, tc.file, rec.msgs)
				}
			}
		})
	}
}
