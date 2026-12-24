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
	"slices"
	"sort"
	"strconv"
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
// fmt.Fprintf (constant format, verbs %s and %v, explicit indexes followed), fmt.Print,
// fmt.Println, fmt.Fprint and fmt.Fprintln whose type has an underlying string type and
// that carries a field: a string-typed field selector (or *string, []string), its
// dereference, or such a value passed through `+`, a slice or index expression, a
// strings.* function, or a function of this package that returns a string
// (dashIfEmpty(r.Reason), derefStr(x.Name), depNoteSuffix(note)). A local assigned from
// any of these (label := dashIfEmpty(r.Reason)) counts as the field, and so does the
// value variable of a range over such a list or over a bare []string name or its
// dereference (for _, reason := range p.DegradedReasons, range *reasons); a range over
// a literal list the code wrote itself does not. A call to
// cliout.SanitizeForTerminal, or to any other package, ends the search. Same-package
// helpers that return only text of their own are named in fixedTextHelpers. A value
// printed byte for byte on purpose (a credential the server mints and shows once)
// carries a `//textsafety:raw <reason>` comment: at the end of the call line, or alone
// on the line above it.
//
// What it does not check: text that reaches a print call through a string function
// parameter (printHeader(name) printing name), a struct- or map-typed value handed to a
// helper (topProjectHealthFactorDetail(rs.Factors)), a value a helper fetches itself
// (requestUserLabel), fmt.Sprintf, or a method call; a non-constant format; %q (already
// escaped); Table.Row (it encodes every cell); other packages. Errors returned to Run are
// encoded centrally there. Those sites are encoded by hand and covered by the
// end-to-end tests in terminal_text_test.go.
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
// and nothing else: a non-string field, %q, a wrapped field, a fixed-text helper and a
// marked line are clean.
func TestTerminalText_GuardSeesARawField(t *testing.T) {
	dir := t.TempDir()
	src := `package fixture

import (
	"fmt"
	"os"
	"strings"

	"github.com/keyorixhq/keyorix/cli/internal/cliout"
)

type state string

type item struct {
	Name, Comment *string
	Title         string
	ID            int
	State         state
	Tags          []string
}

const rowFmt = "%-10s\n"

func derefStr(p *string) string   { return *p }
func pass(s string) string        { return s }
func statusMark(s string) string  { return "PASS" }
func count(s string) int          { return len(s) }

func f(p *item) {
	fmt.Printf("%-5d %-24s %s\n", 1, derefStr(p.Name), p.Title)
	fmt.Println("x", *p.Comment, p.ID)
	fmt.Printf("%q %v %v\n", p.Title, p.ID, p.State)
	fmt.Printf("%s\n", cliout.SanitizeForTerminal(p.Title))
	fmt.Printf(rowFmt, p.Title)
	desc := p.Title
	n := "local"
	fmt.Println(desc, n, os.DevNull)
	//textsafety:raw test
	fmt.Printf("%s\n", p.Title)
	fmt.Println(pass(p.Title))
	fmt.Println(p.Title + "x")
	fmt.Println(p.Title[:1])
	fmt.Println(strings.Join(p.Tags, ","))
	label := pass(derefStr(p.Name))
	fmt.Println(label)
	fmt.Printf("%[2]d %[1]s\n", p.Title, p.ID)
	fmt.Println(pass(cliout.SanitizeForTerminal(p.Title)), statusMark(p.Title), count(p.Title))
	fmt.Println(p.Title) //textsafety:raw test
	fmt.Println(*p.Comment)
}

func g(p *item, reasons *[]string) {
	for _, r := range p.Tags {
		fmt.Printf("  - %s\n", r)
	}
	for _, r := range *reasons {
		fmt.Printf("  - %s\n", r)
	}
	for _, r := range []string{"fixed"} {
		fmt.Println(r)
	}
	for _, r := range p.Tags {
		fmt.Println(cliout.SanitizeForTerminal(r))
	}
	for i := range p.Tags {
		fmt.Println(i)
	}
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
	want := []string{"derefStr(p.Name)", "p.Title", "*p.Comment", "p.State", "p.Title", "desc",
		"pass(p.Title)", `p.Title + "x"`, "p.Title[:1]", `strings.Join(p.Tags, ",")`, "label", "p.Title", "*p.Comment", "r", "r"}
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
	sources := map[string][]byte{}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		sources[name] = src
		file, err := parser.ParseFile(fset, name, src, parser.ParseComments)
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
	pkg, err := conf.Check(files[0].Name.Name, fset, files, info)
	if err != nil {
		return nil, fmt.Errorf("type-check: %w", err)
	}

	// carries reports whether e holds server text: a field shape or a local assigned from
	// one, or such a value passed through `+`, a slice or index expression, a strings.*
	// function or a same-package function that returns a string (dashIfEmpty(r.Reason)).
	// cliout.SanitizeForTerminal and every other foreign call stop the search.
	fromField := map[types.Object]bool{}
	var carries func(e ast.Expr) bool
	carries = func(e ast.Expr) bool {
		switch x := e.(type) {
		case *ast.ParenExpr:
			return carries(x.X)
		case *ast.StarExpr:
			return carries(x.X)
		case *ast.Ident:
			return fromField[info.Uses[x]] && textTyped(info.Types[x].Type)
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok {
				if _, isPkg := info.Uses[id].(*types.PkgName); isPkg {
					return false // a package-level name, not a field
				}
			}
			return textTyped(info.Types[x].Type)
		case *ast.BinaryExpr:
			return x.Op == token.ADD && (carries(x.X) || carries(x.Y))
		case *ast.SliceExpr:
			return carries(x.X)
		case *ast.IndexExpr:
			return carries(x.X)
		case *ast.CallExpr:
			if !passesTextThrough(info, pkg, x) {
				return false
			}
			return slices.ContainsFunc(x.Args, carries)
		}
		return false
	}

	// fromField holds local variables assigned from server text (desc := p.Description,
	// label := dashIfEmpty(r.Reason)), so printing the variable counts as printing the
	// field. Repeated until no new variable is added, for chains of locals.
	for changed := true; changed; {
		changed = false
		for _, file := range files {
			ast.Inspect(file, func(n ast.Node) bool {
				if rs, ok := n.(*ast.RangeStmt); ok && rangesOverText(rs.X, carries, info) {
					if id, ok := rs.Value.(*ast.Ident); ok {
						if obj := info.Defs[id]; obj != nil && !fromField[obj] {
							fromField[obj], changed = true, true
						}
					}
				}
				if as, ok := n.(*ast.AssignStmt); ok && len(as.Lhs) == len(as.Rhs) {
					for i, l := range as.Lhs {
						id, ok := l.(*ast.Ident)
						if !ok || !carries(as.Rhs[i]) {
							continue
						}
						obj := info.Defs[id]
						if obj == nil {
							obj = info.Uses[id]
						}
						if obj != nil && !fromField[obj] {
							fromField[obj], changed = true, true
						}
					}
				}
				return true
			})
		}
	}

	var out []rawFieldPrint
	for _, file := range files {
		// A trailing marker exempts its own line, a marker on a line of its own the next.
		rawLines := map[int]bool{}
		src := sources[fset.Position(file.Pos()).Filename]
		for _, cg := range file.Comments {
			for _, c := range cg.List {
				if strings.Contains(c.Text, "//textsafety:raw ") {
					p := fset.Position(c.Pos())
					lineStart := p.Offset - (p.Column - 1)
					if strings.TrimSpace(string(src[lineStart:p.Offset])) == "" {
						rawLines[p.Line+1] = true
					} else {
						rawLines[p.Line] = true
					}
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
				if !textArg(i) || !carries(a) {
					continue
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
// ('*' width/precision arguments count as 'd'; 0 for an argument no verb uses). An
// explicit index (%[2]s) moves to that argument; an argument used by several verbs
// keeps 's' or 'v' if any of them is one.
func formatVerbs(format string) []byte {
	var verbs []byte
	arg := 0
	use := func(v byte) {
		for len(verbs) <= arg {
			verbs = append(verbs, 0)
		}
		if verbs[arg] != 's' && verbs[arg] != 'v' {
			verbs[arg] = v
		}
		arg++
	}
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			continue
		}
		i++
		for i < len(format) && strings.IndexByte("+-# 0123456789.[]*", format[i]) >= 0 {
			switch format[i] {
			case '[':
				if j := strings.IndexByte(format[i:], ']'); j > 0 {
					if n, err := strconv.Atoi(format[i+1 : i+j]); err == nil && n > 0 {
						arg = n - 1
						i += j
					}
				}
			case '*':
				use('d')
			}
			i++
		}
		if i < len(format) && format[i] != '%' {
			use(format[i])
		}
	}
	return verbs
}

// fixedTextHelpers are same-package functions that take a server field but return only
// text they build themselves, so their result is not server text.
var fixedTextHelpers = map[string]bool{
	"lastUsedLabel":      true, // "—", "never" or a day count
	"statusMark":         true, // PASS, GAP, UNK or n/a
	"sanitizeDigestBody": true, // encodes every line with cliout.SanitizeForTerminal
}

// passesTextThrough reports whether call may return its arguments' text: a strings.*
// function, or a function of this package (other than fixedTextHelpers) whose single
// result is a string.
func passesTextThrough(info *types.Info, pkg *types.Package, call *ast.CallExpr) bool {
	var id *ast.Ident
	switch f := call.Fun.(type) {
	case *ast.Ident:
		id = f
	case *ast.SelectorExpr:
		if x, ok := f.X.(*ast.Ident); ok {
			if pn, ok := info.Uses[x].(*types.PkgName); ok {
				return pn.Imported().Path() == "strings"
			}
		}
		return false
	default:
		return false
	}
	fn, ok := info.Uses[id].(*types.Func)
	if !ok || fn.Pkg() != pkg || fixedTextHelpers[fn.Name()] {
		return false
	}
	res := fn.Signature().Results()
	return res.Len() == 1 && textTyped(res.At(0).Type())
}

// textTyped reports a string type, a pointer to one, or a slice of either.
func textTyped(t types.Type) bool {
	if t == nil {
		return false
	}
	switch u := t.Underlying().(type) {
	case *types.Basic:
		return u.Info()&types.IsString != 0
	case *types.Pointer:
		return textTyped(u.Elem())
	case *types.Slice:
		return textTyped(u.Elem())
	}
	return false
}

// rangesOverText reports whether the value variable of `for _, v := range x` holds server
// text: x is a text-typed list (a []string field, or a list parameter or local handed to
// this function) and not a literal list the code wrote itself. A list that carries a
// field is covered by carries; a bare name or its dereference (`range *reasons`) is
// treated as foreign because the guard does not follow values into parameters.
func rangesOverText(x ast.Expr, carries func(ast.Expr) bool, info *types.Info) bool {
	if carries(x) {
		return true
	}
	for {
		switch v := x.(type) {
		case *ast.ParenExpr:
			x = v.X
			continue
		case *ast.StarExpr:
			x = v.X
			continue
		}
		break
	}
	if _, ok := x.(*ast.Ident); !ok {
		return false
	}
	t := info.Types[x].Type
	if s, ok := t.Underlying().(*types.Slice); ok {
		return textTyped(s)
	}
	if p, ok := t.Underlying().(*types.Pointer); ok {
		if s, ok := p.Elem().Underlying().(*types.Slice); ok {
			return textTyped(s)
		}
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
