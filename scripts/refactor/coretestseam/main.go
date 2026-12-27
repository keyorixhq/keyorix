// Command coretestseam rewrites in-package test files of internal/core so they
// reach KeyorixCore.storage and KeyorixCore.now only through exported methods,
// the seam step of the ADR-121 test moves (CORE-SPLIT-PLAN-OPUS-1 section 3.2).
// A file rewritten this way can later move to internal/core/coretests without a
// new production hook.
//
//	x.storage            (read)          -> x.StorageForTesting()
//	x.now()                              -> x.EffectiveNow()
//	x.now = f                            -> x.SetClockForTesting(f)
//	&KeyorixCore{storage: s[, now: f]}   -> bareCoreForTest(s, f)  (nil when absent)
//
// Only selectors that go/types resolves to a field of the package's KeyorixCore
// are touched; a field of the same name on another type is left alone.
// bareCoreForTest is not generated: the package keeps one copy in
// bare_core_kit_test.go (NewKeyorixCore plus a zero PasswordPolicy plus
// SetClockForTesting), so a converted core keeps the struct literal's zero
// password policy.
//
// Left alone and counted per file ("left"): storage writes (they need a swap
// seam), &x.storage, multi-assignments to now, KeyorixCore literals with other
// fields or without &, and value uses of x.now that are not calls.
//
// Usage: go run ./scripts/refactor/coretestseam [-pkg ./internal/core] [-n] file_test.go...
// File names are relative to the package directory. -n prints the counts
// without writing. The package and its test dependencies are compiled first
// (go list -export), and any type error stops the run before a file is written.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/format"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

func main() {
	pkg := flag.String("pkg", "./internal/core", "package whose test files to rewrite")
	dry := flag.Bool("n", false, "print the counts, do not write")
	flag.Parse()
	if flag.NArg() == 0 {
		_, _ = fmt.Fprintln(os.Stderr, "usage: coretestseam [-pkg ./internal/core] [-n] file_test.go...")
		os.Exit(2)
	}
	if err := run(*pkg, flag.Args(), !*dry, os.Stdout); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "coretestseam:", err)
		os.Exit(1)
	}
}

func goList(args ...string) ([]byte, error) {
	cmd := exec.Command("go", append([]string{"list"}, args...)...) // #nosec G204 -- fixed "go list"; args are fixed flags plus the -pkg value the operator passed to this hand-run dev tool, no remote input
	cmd.Stderr = os.Stderr
	return cmd.Output()
}

// run type-checks pkgPath with its in-package test files and rewrites targets.
func run(pkgPath string, targets []string, write bool, w io.Writer) error {
	_, _ = fmt.Fprintf(os.Stderr, "coretestseam: compiling %s and its test dependencies for export data...\n", pkgPath)
	raw, err := goList("-json", pkgPath)
	if err != nil {
		return err
	}
	var meta struct {
		Dir, ImportPath      string
		GoFiles, TestGoFiles []string
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return err
	}
	exports := map[string]string{}
	raw, err = goList("-export", "-deps", "-test", "-f", "{{.ImportPath}}\t{{.Export}}", pkgPath)
	if err != nil {
		return err
	}
	for line := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
		if p, e, ok := strings.Cut(line, "\t"); ok && e != "" && !strings.Contains(p, " ") {
			exports[p] = e
		}
	}
	imp := importer.ForCompiler(token.NewFileSet(), "gc", func(path string) (io.ReadCloser, error) {
		e, ok := exports[path]
		if !ok {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(e) // #nosec G304 -- export file named by go list
	})
	srcs := map[string][]byte{}
	for _, n := range append(slices.Clone(meta.GoFiles), meta.TestGoFiles...) {
		b, err := os.ReadFile(filepath.Join(meta.Dir, n)) // #nosec G304 -- file listed by go list for the operator's package
		if err != nil {
			return err
		}
		srcs[n] = b
	}
	for _, n := range targets {
		if !slices.Contains(meta.TestGoFiles, n) {
			return fmt.Errorf("%s is not an in-package test file of %s", n, meta.ImportPath)
		}
	}
	res, err := rewrite(meta.ImportPath, srcs, targets, imp)
	if err != nil {
		return err
	}
	for _, r := range res {
		if write && r.edits > 0 {
			if err := os.WriteFile(filepath.Join(meta.Dir, r.name), r.out, 0o644); err != nil { // #nosec G306 -- source file, same mode as git checkout
				return err
			}
		}
		_, _ = fmt.Fprintf(w, "%s: %d edits; left: %s\n", r.name, r.edits, formatLeft(r.left))
	}
	if !write {
		_, _ = fmt.Fprintln(w, "dry run (-n): nothing written")
	}
	return nil
}

type result struct {
	name  string
	edits int
	left  map[string]int
	out   []byte
}

// rewrite type-checks the package made of srcs (file name -> source) and
// returns the rewritten form of each target file. It writes nothing.
func rewrite(importPath string, srcs map[string][]byte, targets []string, imp types.Importer) ([]result, error) {
	fset := token.NewFileSet()
	names := make([]string, 0, len(srcs))
	for n := range srcs {
		names = append(names, n)
	}
	sort.Strings(names)
	byName := map[string]*ast.File{}
	var files []*ast.File
	for _, n := range names {
		f, err := parser.ParseFile(fset, n, srcs[n], parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		files = append(files, f)
		byName[n] = f
	}
	info := &types.Info{
		Types:      map[ast.Expr]types.TypeAndValue{},
		Uses:       map[*ast.Ident]types.Object{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
	}
	tpkg, err := (&types.Config{Importer: imp}).Check(importPath, fset, files, info)
	if err != nil {
		return nil, fmt.Errorf("type-check %s: %w", importPath, err)
	}
	kc, _ := tpkg.Scope().Lookup("KeyorixCore").(*types.TypeName)
	if kc == nil {
		return nil, fmt.Errorf("%s declares no KeyorixCore type", importPath)
	}
	var res []result
	for _, n := range targets {
		f := byName[n]
		if f == nil {
			return nil, fmt.Errorf("%s: not in package %s", n, importPath)
		}
		r, err := rewriteFile(fset, f, srcs[n], info, kc)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		r.name = n
		res = append(res, r)
	}
	return res, nil
}

// edit replaces src[start:end] with gen's text; gen renders child nodes through
// sub, which applies the edits nested inside them, so a rewrite inside the
// right-hand side of a clock assignment or a literal's storage value survives.
type edit struct {
	start, end int
	gen        func(sub func(ast.Node) string) string
}

func rewriteFile(fset *token.FileSet, f *ast.File, src []byte, info *types.Info, kc *types.TypeName) (result, error) {
	off := func(p token.Pos) int { return fset.Position(p).Offset }
	isKC := func(t types.Type) bool {
		if p, ok := t.(*types.Pointer); ok {
			t = p.Elem()
		}
		n, ok := t.(*types.Named)
		return ok && n.Obj() == kc
	}
	field := func(e ast.Expr, name string) *ast.SelectorExpr {
		se, ok := ast.Unparen(e).(*ast.SelectorExpr)
		if !ok || se.Sel.Name != name {
			return nil
		}
		s := info.Selections[se]
		if s == nil || s.Kind() != types.FieldVal || !isKC(s.Recv()) {
			return nil
		}
		return se
	}
	var edits []edit
	handled := map[*ast.SelectorExpr]bool{}
	litSeen := map[*ast.CompositeLit]bool{}
	left := map[string]int{}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if x.Tok != token.ASSIGN {
				return true
			}
			for _, lhs := range x.Lhs {
				if se := field(lhs, "storage"); se != nil {
					handled[se] = true
					left["storage write"]++
				}
				if se := field(lhs, "now"); se != nil {
					handled[se] = true
					if len(x.Lhs) != 1 || len(x.Rhs) != 1 {
						left["now multi-assign"]++
						continue
					}
					recv, rhs := se.X, x.Rhs[0]
					edits = append(edits, edit{off(x.Pos()), off(x.End()), func(sub func(ast.Node) string) string {
						return sub(recv) + ".SetClockForTesting(" + sub(rhs) + ")"
					}})
				}
			}
		case *ast.UnaryExpr:
			if x.Op != token.AND {
				return true
			}
			if se := field(x.X, "storage"); se != nil {
				handled[se] = true
				left["storage address"]++
				return true
			}
			cl, ok := x.X.(*ast.CompositeLit)
			if !ok || !isKC(info.Types[cl].Type) {
				return true
			}
			litSeen[cl] = true
			var s, nw ast.Expr
			for _, el := range cl.Elts {
				kv, ok := el.(*ast.KeyValueExpr)
				var key *ast.Ident
				if ok {
					key, _ = kv.Key.(*ast.Ident)
				}
				switch {
				case key == nil:
					left["literal with other fields"]++
					return true
				case key.Name == "storage":
					s = kv.Value
				case key.Name == "now":
					nw = kv.Value
				default:
					left["literal with other fields"]++
					return true
				}
			}
			edits = append(edits, edit{off(x.Pos()), off(x.End()), func(sub func(ast.Node) string) string {
				arg := func(e ast.Expr) string {
					if e == nil {
						return "nil"
					}
					return sub(e)
				}
				return "bareCoreForTest(" + arg(s) + ", " + arg(nw) + ")"
			}})
			return true
		case *ast.CompositeLit:
			if !litSeen[x] && isKC(info.Types[x].Type) {
				left["literal without &"]++
			}
		}
		return inspectInner(field, handled, left, &edits, off)(n)
	})

	out, err := apply(src, edits, off)
	if err != nil {
		return result{}, err
	}
	if len(edits) > 0 {
		if out, err = format.Source(out); err != nil {
			return result{}, fmt.Errorf("gofmt of rewritten file: %w", err)
		}
	}
	return result{edits: len(edits), left: left, out: out}, nil
}

// inspectInner handles the selector and call forms. It is shared by the main
// walk and the walk over a converted literal's field values.
func inspectInner(field func(ast.Expr, string) *ast.SelectorExpr, handled map[*ast.SelectorExpr]bool, left map[string]int, edits *[]edit, off func(token.Pos) int) func(ast.Node) bool {
	return func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if se := field(x.Fun, "now"); se != nil && len(x.Args) == 0 && !handled[se] {
				handled[se] = true
				recv := se.X
				*edits = append(*edits, edit{off(x.Pos()), off(x.End()), func(sub func(ast.Node) string) string {
					return sub(recv) + ".EffectiveNow()"
				}})
			}
		case *ast.SelectorExpr:
			if handled[x] {
				return true
			}
			if se := field(x, "storage"); se != nil {
				handled[se] = true
				recv := se.X
				*edits = append(*edits, edit{off(x.Pos()), off(x.End()), func(sub func(ast.Node) string) string {
					return sub(recv) + ".StorageForTesting()"
				}})
				return false
			}
			if se := field(x, "now"); se != nil {
				handled[se] = true
				left["now value use"]++
			}
		}
		return true
	}
}

// apply renders src with the edits. Edits come from AST nodes, so any two are
// either nested or disjoint; an inner edit is rendered when its outer edit's gen
// calls sub on a node containing it, and an inner edit no gen reached is an error
// (the rewrite would silently drop it).
func apply(src []byte, edits []edit, off func(token.Pos) int) ([]byte, error) {
	sort.SliceStable(edits, func(i, j int) bool {
		if edits[i].start != edits[j].start {
			return edits[i].start < edits[j].start
		}
		return edits[i].end > edits[j].end
	})
	var render func(lo, hi int, es []edit) (string, int, error)
	render = func(lo, hi int, es []edit) (string, int, error) {
		var b strings.Builder
		pos, done := lo, 0
		for i := 0; i < len(es); {
			e := es[i]
			if e.start < pos {
				return "", 0, fmt.Errorf("overlapping edits at offset %d", e.start)
			}
			j := i + 1
			for j < len(es) && es[j].start < e.end {
				if es[j].end > e.end {
					return "", 0, fmt.Errorf("overlapping edits at offset %d", es[j].start)
				}
				j++
			}
			inner := es[i+1 : j]
			used := 0
			var subErr error
			sub := func(n ast.Node) string {
				nlo, nhi := off(n.Pos()), off(n.End())
				var in []edit
				for _, ie := range inner {
					if ie.start >= nlo && ie.end <= nhi {
						in = append(in, ie)
					}
				}
				s, k, err := render(nlo, nhi, in)
				if err != nil && subErr == nil {
					subErr = err
				}
				used += k
				return s
			}
			b.Write(src[pos:e.start])
			b.WriteString(e.gen(sub))
			if subErr != nil {
				return "", 0, subErr
			}
			if used != len(inner) {
				return "", 0, fmt.Errorf("edit at offset %d would drop %d nested edits", e.start, len(inner)-used)
			}
			done += 1 + used
			pos = e.end
			i = j
		}
		b.Write(src[pos:hi])
		return b.String(), done, nil
	}
	s, _, err := render(0, len(src), edits)
	return []byte(s), err
}

// formatLeft prints the left-alone counts sorted by kind, or "none".
func formatLeft(left map[string]int) string {
	if len(left) == 0 {
		return "none"
	}
	kinds := make([]string, 0, len(left))
	for k := range left {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	parts := make([]string, len(kinds))
	for i, k := range kinds {
		parts[i] = fmt.Sprintf("%s=%d", k, left[k])
	}
	return strings.Join(parts, ", ")
}
