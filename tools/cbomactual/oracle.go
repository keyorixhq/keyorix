package main

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Declared reads the algorithm names the inventory declares: every string
// literal assigned to an Algorithm-named field (composite literal key or
// selector assignment) in the non-test files of dir, normalised by Canon.
func Declared(dir string) (map[string][]string, error) {
	out := map[string][]string{}
	fset := token.NewFileSet()
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, n), nil, 0)
		if err != nil {
			return nil, err
		}
		record := func(e ast.Expr) {
			ast.Inspect(e, func(x ast.Node) bool {
				if bl, ok := x.(*ast.BasicLit); ok && bl.Kind == token.STRING {
					if s, err := strconv.Unquote(bl.Value); err == nil {
						for _, w := range strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == ',' || r == '(' || r == ')' || r == ' ' }) {
							for _, t := range Canon(w) {
								out[t] = append(out[t], n)
							}
						}
					}
				}
				return true
			})
		}
		ast.Inspect(f, func(x ast.Node) bool {
			switch v := x.(type) {
			case *ast.KeyValueExpr:
				if id, ok := v.Key.(*ast.Ident); ok && strings.HasSuffix(id.Name, "Algorithm") {
					record(v.Value)
				}
			case *ast.AssignStmt:
				for i, l := range v.Lhs {
					if s, ok := l.(*ast.SelectorExpr); ok && strings.HasSuffix(s.Sel.Name, "Algorithm") && len(v.Lhs) == len(v.Rhs) {
						record(v.Rhs[i])
					}
				}
			}
			return true
		})
	}
	return out, nil
}

// Extra is a declaration made in a published document rather than in the
// inventory code.
type Extra struct{ Token, Source, Marker, Note string }

func ReadExtra(path string) ([]Extra, error) {
	rows, err := readTSV(path, 4)
	if err != nil {
		return nil, err
	}
	var out []Extra
	for _, r := range rows {
		out = append(out, Extra{r[0], r[1], r[2], r[3]})
	}
	return out, nil
}

// Allow is one explicit, reasoned exemption for a weak primitive.
type Allow struct{ File, Func, Token, Reason string }

// ReadAllow reads one allowlist TSV file, or every *.tsv fragment of a
// directory (one file per source file, so PRs edit separate files).
func ReadAllow(path string) ([]Allow, error) {
	files := []string{path}
	if st, err := os.Stat(path); err == nil && st.IsDir() {
		var err error
		if files, err = filepath.Glob(filepath.Join(path, "*.tsv")); err != nil {
			return nil, err
		}
		sort.Strings(files)
	}
	var out []Allow
	for _, f := range files {
		rows, err := readTSV(f, 4)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if strings.TrimSpace(r[3]) == "" {
				return nil, fmt.Errorf("%s: row %v has no reason", f, r[:3])
			}
			out = append(out, Allow{r[0], r[1], r[2], r[3]})
		}
	}
	return out, nil
}

func readTSV(path string, cols int) ([][]string, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-named input file (CLI flag)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out [][]string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := sc.Text()
		if strings.TrimSpace(l) == "" || strings.HasPrefix(l, "#") {
			continue
		}
		p := strings.Split(l, "\t")
		if len(p) != cols {
			return nil, fmt.Errorf("%s: want %d tab-separated columns, got %d in %q", path, cols, len(p), l)
		}
		out = append(out, p)
	}
	return out, sc.Err()
}

// Result is the oracle's verdict.
type Result struct {
	Undeclared     map[string][]Ref // product scope, token -> refs
	UndeclaredTool map[string][]Ref // tooling scope
	UnlistedWeak   []Ref            // weak, no allowlist row (any scope)
	AllowedWeak    []AllowedHit
	StaleAllow     []Allow
	ActualTokens   map[string]int
	DeclaredTokens []string
}

type AllowedHit struct {
	Ref
	Token, Reason string
}

// Evaluate applies the oracle: actual tokens must be declared; weak tokens
// must be allowlisted by (file, func, token).
func Evaluate(refs []Ref, declared map[string][]string, extra []Extra, allow []Allow) Result {
	decl := map[string]bool{}
	for t := range declared {
		decl[t] = true
	}
	for _, e := range extra {
		decl[e.Token] = true
	}
	res := Result{Undeclared: map[string][]Ref{}, UndeclaredTool: map[string][]Ref{}, ActualTokens: map[string]int{}}
	for t := range decl {
		res.DeclaredTokens = append(res.DeclaredTokens, t)
	}
	sort.Strings(res.DeclaredTokens)
	used := make([]bool, len(allow))
	for _, r := range refs {
		for _, t := range r.Tokens {
			res.ActualTokens[t]++
			if !decl[t] {
				if r.Scope == "product" {
					res.Undeclared[t] = append(res.Undeclared[t], r)
				} else {
					res.UndeclaredTool[t] = append(res.UndeclaredTool[t], r)
				}
			}
		}
		for _, w := range r.Weak {
			hit := false
			for i, a := range allow {
				if a.File == r.File && a.Func == r.Func && a.Token == w {
					used[i], hit = true, true
					res.AllowedWeak = append(res.AllowedWeak, AllowedHit{r, w, a.Reason})
					break
				}
			}
			if !hit {
				rr := r
				rr.Weak = []string{w}
				res.UnlistedWeak = append(res.UnlistedWeak, rr)
			}
		}
	}
	for i, a := range allow {
		if !used[i] {
			res.StaleAllow = append(res.StaleAllow, a)
		}
	}
	return res
}
