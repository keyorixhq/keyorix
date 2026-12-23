// SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending

// Package dictgen builds a fuzz dictionary from Go source: the string and
// integer literals a package compares its input against.
//
// It parses files with go/parser only (no type checking, no build), so it runs
// on any tree, including one that does not compile on the current platform.
// Collected sites:
//
//   - comparison operands: ==, !=, <, <=, >, >= (kind "cmp");
//   - switch case values (kind "case");
//   - keys of map composite literals written with a map type, and string
//     literal index expressions m["k"] (kind "mapkey");
//   - literal arguments of bytes.* / strings.* matchers such as HasPrefix,
//     HasSuffix, Contains, Equal, EqualFold, Index, Cut, TrimPrefix
//     (kind "call:bytes.HasPrefix" etc.).
//
// A literal is a string, rune or integer literal, a []byte("...") or
// string("...") conversion of one, a byte-array/slice composite literal of
// byte-sized constants ([4]byte{'K','X','K','S'}), or an identifier naming a
// package-level const or var initialised with one of those. An integer yields
// its decimal text and its binary forms: one byte if it fits, otherwise the
// big- and little-endian encodings at the smallest width of 2, 4 or 8 bytes.
//
// Output is deterministic: tokens are ranked by number of sites (then length,
// then bytes), cut to MaxTokens, and returned sorted by bytes. Positions are
// slash paths relative to the walk root.
package dictgen

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Options bound what is collected. Zero fields take the defaults.
type Options struct {
	MaxTokens    int  // default 256
	MaxLen       int  // bytes, default 64
	IncludeTests bool // also parse _test.go files
}

func (o Options) withDefaults() Options {
	if o.MaxTokens <= 0 {
		o.MaxTokens = 256
	}
	if o.MaxLen <= 0 {
		o.MaxLen = 64
	}
	return o
}

// Site is one source position a token was collected from.
type Site struct {
	Kind string // cmp, case, mapkey, call:<pkg>.<Func>
	Pos  string // file:line:col, slash path relative to the walk root
}

// Token is one dictionary entry and every site it came from (sorted).
type Token struct {
	Value []byte
	Sites []Site
}

// Result is a generation run.
type Result struct {
	Tokens  []Token // sorted by Value
	Files   int     // Go files parsed
	Dropped int     // distinct tokens cut by MaxTokens
	TooLong int     // distinct literals over MaxLen, never collected
}

// matcherFuncs are the bytes/strings functions whose literal arguments are
// tokens the input is matched against.
var matcherFuncs = map[string]bool{
	"HasPrefix": true, "HasSuffix": true, "Contains": true, "ContainsAny": true,
	"Equal": true, "EqualFold": true, "Compare": true, "Index": true,
	"LastIndex": true, "IndexAny": true, "Count": true, "Cut": true,
	"CutPrefix": true, "CutSuffix": true, "TrimPrefix": true, "TrimSuffix": true,
	"Split": true, "SplitN": true, "SplitAfter": true,
}

// Generate walks root. With recursive set it descends into subdirectories,
// skipping testdata, vendor and names starting with '.' or '_' (the go tool's
// rules); otherwise it reads root's own files only.
func Generate(root string, recursive bool, opt Options) (Result, error) {
	opt = opt.withDefaults()
	fsys := os.DirFS(root)
	var files []string
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p == "." {
				return nil
			}
			name := d.Name()
			if !recursive || name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
				return fs.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(p, ".go") && (opt.IncludeTests || !strings.HasSuffix(p, "_test.go")) {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	slices.Sort(files)

	c := &collector{maxLen: opt.MaxLen, sites: map[string][]Site{}, tooLong: map[string]bool{}}
	// Parse every file first: package-level consts/vars are resolved across the
	// files of one directory.
	byDir := map[string][]*ast.File{}
	var dirs []string
	c.fset = token.NewFileSet()
	for _, p := range files {
		src, err := fs.ReadFile(fsys, p)
		if err != nil {
			return Result{}, err
		}
		f, err := parser.ParseFile(c.fset, p, src, parser.SkipObjectResolution)
		if err != nil {
			return Result{}, fmt.Errorf("dictgen: %w", err)
		}
		dir := path.Dir(p)
		if _, ok := byDir[dir]; !ok {
			dirs = append(dirs, dir)
		}
		byDir[dir] = append(byDir[dir], f)
	}
	for _, dir := range dirs {
		c.consts = packageLiterals(byDir[dir])
		for _, f := range byDir[dir] {
			ast.Inspect(f, c.visit)
		}
	}
	return c.result(len(files), opt.MaxTokens), nil
}

type collector struct {
	fset    *token.FileSet
	maxLen  int
	consts  map[string]ast.Expr
	sites   map[string][]Site
	tooLong map[string]bool
}

func (c *collector) visit(n ast.Node) bool {
	switch n := n.(type) {
	case *ast.BinaryExpr:
		switch n.Op {
		case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
			c.add(n.X, "cmp")
			c.add(n.Y, "cmp")
		}
	case *ast.CaseClause:
		for _, e := range n.List {
			c.add(e, "case")
		}
	case *ast.CompositeLit:
		if _, ok := n.Type.(*ast.MapType); ok {
			for _, el := range n.Elts {
				if kv, ok := el.(*ast.KeyValueExpr); ok {
					c.add(kv.Key, "mapkey")
				}
			}
		}
	case *ast.IndexExpr:
		if lit, ok := n.Index.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			c.add(lit, "mapkey")
		}
	case *ast.CallExpr:
		sel, ok := n.Fun.(*ast.SelectorExpr)
		if !ok {
			break
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok || (pkg.Name != "bytes" && pkg.Name != "strings") || !matcherFuncs[sel.Sel.Name] {
			break
		}
		for _, a := range n.Args {
			c.add(a, "call:"+pkg.Name+"."+sel.Sel.Name)
		}
	}
	return true
}

func (c *collector) add(e ast.Expr, kind string) {
	vals := c.literal(e, 0)
	if len(vals) == 0 {
		return
	}
	p := c.fset.Position(e.Pos())
	site := Site{Kind: kind, Pos: fmt.Sprintf("%s:%d:%d", p.Filename, p.Line, p.Column)}
	for _, v := range vals {
		if len(v) == 0 {
			continue
		}
		if len(v) > c.maxLen {
			c.tooLong[string(v)] = true
			continue
		}
		c.sites[string(v)] = append(c.sites[string(v)], site)
	}
}

// literal returns the token byte strings e denotes, or nil. depth bounds
// identifier chains (const A = B).
func (c *collector) literal(e ast.Expr, depth int) [][]byte {
	if depth > 4 {
		return nil
	}
	switch e := e.(type) {
	case *ast.ParenExpr:
		return c.literal(e.X, depth+1)
	case *ast.BasicLit:
		return basicLit(e)
	case *ast.Ident:
		if def, ok := c.consts[e.Name]; ok {
			return c.literal(def, depth+1)
		}
	case *ast.CallExpr: // []byte("x"), string("x"), []byte{...}
		if len(e.Args) == 1 && (isByteSlice(e.Fun) || isIdent(e.Fun, "string")) {
			return c.literal(e.Args[0], depth+1)
		}
	case *ast.CompositeLit:
		if !isByteSlice(e.Type) && !isByteArray(e.Type) {
			return nil
		}
		b := make([]byte, 0, len(e.Elts))
		for _, el := range e.Elts {
			v, ok := byteConst(el)
			if !ok {
				return nil
			}
			b = append(b, v)
		}
		return [][]byte{b}
	}
	return nil
}

func basicLit(l *ast.BasicLit) [][]byte {
	switch l.Kind {
	case token.STRING:
		if s, err := strconv.Unquote(l.Value); err == nil {
			return [][]byte{[]byte(s)}
		}
	case token.CHAR:
		if r, _, _, err := strconv.UnquoteChar(strings.Trim(l.Value, "'"), '\''); err == nil {
			if r < 0x100 {
				return [][]byte{{byte(r)}}
			}
			return [][]byte{[]byte(string(r))}
		}
	case token.INT:
		v, err := strconv.ParseUint(l.Value, 0, 64)
		if err != nil {
			return nil
		}
		out := [][]byte{[]byte(strconv.FormatUint(v, 10))}
		switch {
		case v <= 0xff:
			out = append(out, []byte{byte(v)})
		case v <= 0xffff:
			out = append(out, binary.BigEndian.AppendUint16(nil, uint16(v)), binary.LittleEndian.AppendUint16(nil, uint16(v)))
		case v <= 0xffffffff:
			out = append(out, binary.BigEndian.AppendUint32(nil, uint32(v)), binary.LittleEndian.AppendUint32(nil, uint32(v)))
		default:
			out = append(out, binary.BigEndian.AppendUint64(nil, v), binary.LittleEndian.AppendUint64(nil, v))
		}
		return out
	}
	return nil
}

func byteConst(e ast.Expr) (byte, bool) {
	l, ok := e.(*ast.BasicLit)
	if !ok {
		return 0, false
	}
	switch l.Kind {
	case token.CHAR:
		r, _, _, err := strconv.UnquoteChar(strings.Trim(l.Value, "'"), '\'')
		return byte(r), err == nil && r < 0x100
	case token.INT:
		v, err := strconv.ParseUint(l.Value, 0, 8)
		return byte(v), err == nil
	}
	return 0, false
}

func isIdent(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name
}

func isByteSlice(e ast.Expr) bool {
	at, ok := e.(*ast.ArrayType)
	return ok && at.Len == nil && (isIdent(at.Elt, "byte") || isIdent(at.Elt, "uint8"))
}

func isByteArray(e ast.Expr) bool {
	at, ok := e.(*ast.ArrayType)
	return ok && at.Len != nil && (isIdent(at.Elt, "byte") || isIdent(at.Elt, "uint8"))
}

// packageLiterals maps each package-level const/var name that has exactly one
// initialiser to that expression. Names declared twice (build-tagged variants)
// are dropped: without build context neither value is known to apply.
func packageLiterals(files []*ast.File) map[string]ast.Expr {
	out := map[string]ast.Expr{}
	dup := map[string]bool{}
	for _, f := range files {
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || (gd.Tok != token.CONST && gd.Tok != token.VAR) {
				continue
			}
			for _, s := range gd.Specs {
				vs := s.(*ast.ValueSpec)
				if len(vs.Names) != len(vs.Values) {
					continue
				}
				for i, n := range vs.Names {
					if _, seen := out[n.Name]; seen {
						dup[n.Name] = true
					}
					out[n.Name] = vs.Values[i]
				}
			}
		}
	}
	for n := range dup {
		delete(out, n)
	}
	return out
}

func (c *collector) result(files, maxTokens int) Result {
	toks := make([]Token, 0, len(c.sites))
	for v, sites := range c.sites {
		slices.SortFunc(sites, func(a, b Site) int {
			return cmp.Or(cmp.Compare(a.Pos, b.Pos), cmp.Compare(a.Kind, b.Kind))
		})
		toks = append(toks, Token{Value: []byte(v), Sites: slices.Compact(sites)})
	}
	slices.SortFunc(toks, func(a, b Token) int {
		return cmp.Or(cmp.Compare(len(b.Sites), len(a.Sites)), cmp.Compare(len(b.Value), len(a.Value)), bytes.Compare(a.Value, b.Value))
	})
	res := Result{Files: files, TooLong: len(c.tooLong)}
	if len(toks) > maxTokens {
		res.Dropped = len(toks) - maxTokens
		toks = toks[:maxTokens]
	}
	slices.SortFunc(toks, func(a, b Token) int { return bytes.Compare(a.Value, b.Value) })
	res.Tokens = toks
	return res
}

// Values returns the token values in order, for dict.New or dict.Write.
func (r Result) Values() [][]byte {
	out := make([][]byte, len(r.Tokens))
	for i, t := range r.Tokens {
		out[i] = t.Value
	}
	return out
}

// WriteSidecar writes one tab-separated line per site: the Go-quoted token,
// the site kind and the position. Lines follow token order, then position.
func WriteSidecar(w io.Writer, r Result) error {
	if _, err := io.WriteString(w, "# token\tkind\tposition (generated by dictgen)\n"); err != nil {
		return err
	}
	for _, t := range r.Tokens {
		q := strconv.Quote(string(t.Value))
		for _, s := range t.Sites {
			if _, err := fmt.Fprintf(w, "%s\t%s\t%s\n", q, s.Kind, s.Pos); err != nil {
				return err
			}
		}
	}
	return nil
}
