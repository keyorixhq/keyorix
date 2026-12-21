package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/printer"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// TestTerminalText_ForeignFieldsAreEncoded fails when a print call in this package
// formats a string-typed struct field (x.Name, *x.Name, derefStr(x.Name)) as text
// without cliout.SanitizeForTerminal. Such fields hold server-supplied text written by
// other users (secret names, comments, descriptions, certificate subjects); printed raw
// it can carry terminal escape sequences or start a forged line.
//
// What it checks: in the non-test files of this package, every argument of fmt.Printf,
// fmt.Fprintf (constant format, verbs %s and %v), fmt.Print, fmt.Println, fmt.Fprint and
// fmt.Fprintln that is a field selector, its dereference or derefStr(...) and whose type
// (from the type checker) has an underlying string type. A field printed byte for byte on
// purpose (a credential the server mints and shows once) carries a
// `//textsafety:raw <reason>` comment on the call line or the line above.
//
// A local variable assigned straight from such a field (desc := p.Description) counts as
// the field.
//
// What it does not check: text that reaches a print call through a variable assigned
// from anything else (a helper, fmt.Sprintf, a loop over a string slice), or a
// non-constant format; %q (already escaped); Table.Row (it
// encodes every cell); other packages. Errors returned to Run are encoded centrally there.
func TestTerminalText_ForeignFieldsAreEncoded(t *testing.T) {
	findings, err := scanRawFieldPrints(t, ".")
	if err != nil {
		t.Fatal(err)
	}
	g := guardrules.Rollout(t)
	for _, f := range findings {
		g.Errorf("%s: %s printed without cliout.SanitizeForTerminal (or mark the line //textsafety:raw <reason>)", f.pos, f.expr)
	}
}

// TestTerminalText_GuardSeesARawField proves the scanner reports the shapes it claims to
// and nothing else: a non-string field, %q, a wrapped field and a marked line are clean.
func TestTerminalText_GuardSeesARawField(t *testing.T) {
	dir := t.TempDir()
	src := `package fixture

import (
	"fmt"
	"os"
)

type state string

type item struct {
	Name, Comment *string
	Title         string
	ID            int
	State         state
}

const rowFmt = "%-10s\n"

func derefStr(p *string) string { return *p }
func sanitize(s string) string  { return s }

func f(p *item) {
	fmt.Printf("%-5d %-24s %s\n", 1, derefStr(p.Name), p.Title)
	fmt.Println("x", *p.Comment, p.ID)
	fmt.Printf("%q %v %v\n", p.Title, p.ID, p.State)
	fmt.Printf("%s\n", sanitize(p.Title))
	fmt.Printf(rowFmt, p.Title)
	desc := p.Title
	n := "local"
	fmt.Println(desc, n, os.DevNull)
	//textsafety:raw test
	fmt.Printf("%s\n", p.Title)
}
`
	if err := os.WriteFile(filepath.Join(dir, "x.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := scanRawFieldPrints(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range findings {
		got = append(got, f.expr)
	}
	want := []string{"derefStr(p.Name)", "p.Title", "*p.Comment", "p.State", "p.Title", "desc"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("findings = %q, want %q", got, want)
	}
}

type rawFieldPrint struct{ pos, expr string }

// exportData maps every import path this package depends on to its compiled export data,
// so go/types can check the package without golang.org/x/tools.
func exportData(t *testing.T) map[string]string {
	t.Helper()
	cmd := exec.Command("go", "list", "-export", "-deps", "-json=ImportPath,Export", ".")
	cmd.Env = append(os.Environ(), "GOWORK=off")
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			t.Fatalf("go list -export: %v\n%s", err, ee.Stderr)
		}
		t.Fatalf("go list -export: %v", err)
	}
	m := map[string]string{}
	dec := json.NewDecoder(strings.NewReader(string(out)))
	for {
		var p struct{ ImportPath, Export string }
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if p.Export != "" {
			m[p.ImportPath] = p.Export
		}
	}
	return m
}

func scanRawFieldPrints(t *testing.T, dir string) ([]rawFieldPrint, error) {
	fset := token.NewFileSet()
	names, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	var files []*ast.File
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
		if err != nil {
			return nil, err
		}
		files = append(files, file)
	}
	exports := exportData(t)
	conf := types.Config{Importer: importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		f, ok := exports[path]
		if !ok {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(f)
	})}
	info := &types.Info{
		Types: map[ast.Expr]types.TypeAndValue{},
		Defs:  map[*ast.Ident]types.Object{},
		Uses:  map[*ast.Ident]types.Object{},
	}
	if _, err := conf.Check(files[0].Name.Name, fset, files, info); err != nil {
		return nil, fmt.Errorf("type-check: %w", err)
	}

	// fromField holds local variables assigned straight from a field shape
	// (desc := p.Description), so printing the variable counts as printing the field.
	fromField := map[types.Object]bool{}
	for _, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			if as, ok := n.(*ast.AssignStmt); ok && len(as.Lhs) == len(as.Rhs) {
				for i, l := range as.Lhs {
					id, ok := l.(*ast.Ident)
					if !ok || !isFieldShape(as.Rhs[i]) {
						continue
					}
					if obj := info.Defs[id]; obj != nil {
						fromField[obj] = true
					} else if obj := info.Uses[id]; obj != nil {
						fromField[obj] = true
					}
				}
			}
			return true
		})
	}

	var out []rawFieldPrint
	for _, file := range files {
		rawLines := map[int]bool{}
		for _, cg := range file.Comments {
			for _, c := range cg.List {
				if strings.Contains(c.Text, "//textsafety:raw ") {
					l := fset.Position(c.Pos()).Line
					rawLines[l], rawLines[l+1] = true, true
				}
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "fmt" {
				return true
			}
			if rawLines[fset.Position(call.Pos()).Line] {
				return true
			}
			var args []ast.Expr
			textArg := func(int) bool { return true }
			switch sel.Sel.Name {
			case "Printf", "Fprintf":
				fi := 0
				if sel.Sel.Name == "Fprintf" {
					fi = 1
				}
				if len(call.Args) <= fi {
					return true
				}
				fv := info.Types[call.Args[fi]].Value
				if fv == nil || fv.Kind() != constant.String {
					return true // not a constant format
				}
				format := constant.StringVal(fv)
				verbs := formatVerbs(format)
				args = call.Args[fi+1:]
				textArg = func(i int) bool { return i < len(verbs) && (verbs[i] == 's' || verbs[i] == 'v') }
			case "Print", "Println":
				args = call.Args
			case "Fprint", "Fprintln":
				if len(call.Args) == 0 {
					return true
				}
				args = call.Args[1:]
			default:
				return true
			}
			for i, a := range args {
				if !textArg(i) {
					continue
				}
				if id, ok := a.(*ast.Ident); !(ok && fromField[info.Uses[id]]) && !isFieldShape(a) {
					continue
				}
				if se, ok := a.(*ast.SelectorExpr); ok {
					if x, ok := se.X.(*ast.Ident); ok {
						if _, isPkg := info.Uses[x].(*types.PkgName); isPkg {
							continue // a package-level name, not a field
						}
					}
				}
				tv, ok := info.Types[a]
				if !ok {
					continue
				}
				if b, ok := tv.Type.Underlying().(*types.Basic); !ok || b.Info()&types.IsString == 0 {
					continue
				}
				out = append(out, rawFieldPrint{pos: fset.Position(a.Pos()).String(), expr: exprString(fset, a)})
			}
			return true
		})
	}
	return out, nil
}

// formatVerbs returns the verb letter consumed by each argument of a Printf format
// ('*' width/precision arguments count as 'd').
func formatVerbs(format string) []byte {
	var verbs []byte
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			continue
		}
		i++
		for i < len(format) && strings.IndexByte("+-# 0123456789.[]*", format[i]) >= 0 {
			if format[i] == '*' {
				verbs = append(verbs, 'd')
			}
			i++
		}
		if i < len(format) && format[i] != '%' {
			verbs = append(verbs, format[i])
		}
	}
	return verbs
}

// isFieldShape reports the shapes that carry server-supplied text: a selector, its
// dereference, or derefStr(...). The caller drops package-qualified names (constants).
func isFieldShape(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.StarExpr:
		return isFieldShape(x.X)
	case *ast.ParenExpr:
		return isFieldShape(x.X)
	case *ast.CallExpr:
		id, ok := x.Fun.(*ast.Ident)
		return ok && id.Name == "derefStr"
	case *ast.SelectorExpr:
		return true
	}
	return false
}

func exprString(fset *token.FileSet, e ast.Expr) string {
	var b strings.Builder
	if err := printer.Fprint(&b, fset, e); err != nil {
		return fmt.Sprintf("%T", e)
	}
	return b.String()
}
