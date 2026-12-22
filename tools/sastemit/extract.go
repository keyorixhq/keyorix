package sastemit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// entryDirs and skipDir repeat tools/sinkinv (scan.go): the extractor must see
// the same module the inventory saw, and a package main cannot be imported.
var entryDirs = []string{"server/http", "server/grpc", "server/middleware", "internal/backupfmt", "internal/config"}

var skipDir = map[string]bool{".git": true, "web": true, "node_modules": true, "vendor": true, "testdata": true, ".scratch": true, "tmp": true}

var nonProduct = []string{"scripts", "tools", "fuzz", "fuzzkit", "devtools", path.Join("internal", "fuzzutil"), path.Join("internal", "testutil"), "examples"}

func product(file string) bool {
	for _, p := range nonProduct {
		if strings.HasPrefix(file, p+"/") {
			return false
		}
	}
	b := strings.ToLower(file)
	return !strings.Contains(b, "test") && !strings.Contains(b, "fake") && !strings.Contains(b, "mock")
}

// wallRe names calls that check a signature, token or MAC (a key-gated wall).
var wallRe = regexp.MustCompile(`^(Verify[A-Za-z]*|Validate[A-Za-z]*Signature|ValidateToken|CheckSignature|ParseWithClaims|Authenticate[A-Za-z]*)$`)

// authzRe names a function that decides access.
var authzRe = regexp.MustCompile(`^(Authorize|Allow|CanAccess|Can[A-Z]|CheckPermission|CheckAccess|Has[A-Za-z]*(Permission|Role))`)

// Options configures Extract.
type Options struct {
	Root, Module string
	Scan         []ScanRow
	Gap          map[string]bool // nil: no coverage-gap table given
	All          bool            // keep rows the default filter would drop
}

// Result is the tuple list plus an account of everything not listed.
type Result struct {
	Tuples  []Tuple
	Dropped map[string]int // reason -> rows removed by the default filter
	Skipped map[string]int // reason -> rows with no tuple at all
}

type fnode struct {
	dir, key, file string
	exported       bool
	refs           []ref
}

type ref struct{ dir, name string }

type fileInfo struct {
	rel     string
	product bool
	nodes   []*fnode
	wall    map[string]int // func display name -> first wall-call line
	own     []ScanRow
}

// Extract builds the tuple list from the sinkinv rows plus the local rules.
func Extract(o Options) (*Result, error) {
	res := &Result{Dropped: map[string]int{}, Skipped: map[string]int{}}
	fset := token.NewFileSet()
	var files []*fileInfo
	var nodes []*fnode
	cov := newCoverage(o.Module)
	err := filepath.WalkDir(o.Root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(o.Root, p)
		if d.IsDir() {
			if skipDir[d.Name()] || (rel != "." && exists(filepath.Join(p, "go.mod"))) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		rel = filepath.ToSlash(rel)
		f, perr := parser.ParseFile(fset, p, nil, parser.ParseComments)
		if perr != nil {
			return nil // not part of a buildable tree
		}
		if strings.HasSuffix(p, "_test.go") {
			cov.addTest(rel, f)
			return nil
		}
		if strings.HasPrefix(rel, "tools/sinkinv/") || strings.HasPrefix(rel, "tools/sastemit/") {
			return nil // the inventory and this package do not list themselves
		}
		fi := scanFile(fset, f, rel, o.Module)
		fi.product = product(rel) && !ast.IsGenerated(f)
		files = append(files, fi)
		nodes = append(nodes, fi.nodes...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	reach := reachable(nodes)
	cov.close()

	wall := map[string]int{}
	for _, fi := range files {
		for fn, l := range fi.wall {
			wall[fi.rel+"|"+fn] = l
		}
	}

	var rows []ScanRow
	for _, r := range o.Scan {
		if !product(r.File) {
			res.Dropped["non-product"]++
			continue
		}
		rows = append(rows, r)
	}
	for _, fi := range files {
		if !fi.product {
			continue
		}
		for _, r := range fi.own {
			r.Reach = reach[r.File+"|"+r.Func]
			rows = append(rows, r)
		}
	}

	ordinal := map[string]int{}
	slices.SortStableFunc(rows, func(a, b ScanRow) int {
		if c := strings.Compare(a.File, b.File); c != 0 {
			return c
		}
		return a.Line - b.Line
	})
	for _, r := range rows {
		kind, ok := kindOf[r.Class]
		if !ok {
			res.Skipped["no-template"]++
			continue
		}
		k := r.File + "|" + r.Func + "|" + r.Class
		ordinal[k]++
		t := Tuple{ID: makeID(r.File, r.Func, r.Class, ordinal[k]), Kind: kind, Class: r.Class, Func: r.Func, File: r.File, Line: r.Line,
			Reach: r.Reach, Severity: severity[r.Class], Detail: r.Detail}
		t.Score = scoreOf(t.Severity, t.Reach)
		t.Harness = "no"
		switch {
		case cov.covers(r.File, r.Func):
			t.Harness = "yes:name"
		case o.Gap != nil && !isLocal(r.Class) && !o.Gap[gapKey(r.File, r.Func, r.Class)]:
			t.Harness = "yes:replay"
		}
		if l, ok := wall[r.File+"|"+r.Func]; ok && l < r.Line && kind != KindCrypto {
			t.Gated = true
		}
		switch {
		case o.All:
		case !t.Reach:
			res.Dropped["unreachable"]++
			continue
		case t.Harness != "no":
			res.Dropped["has-harness"]++
			continue
		case t.Gated:
			res.Dropped["gated"]++
			continue
		}
		res.Tuples = append(res.Tuples, t)
	}
	SortTuples(res.Tuples)
	return res, nil
}

func isLocal(class string) bool {
	return class == ClassAllocMul || class == ClassAuthzName || class == ClassCSV
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func importName(p string) string {
	parts := strings.Split(p, "/")
	n := parts[len(parts)-1]
	if regexp.MustCompile(`^v\d+$`).MatchString(n) && len(parts) > 1 {
		n = parts[len(parts)-2]
	}
	if i := strings.Index(n, ".v"); i > 0 {
		n = n[:i]
	}
	return n
}

func recvType(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.StarExpr:
		return recvType(v.X)
	case *ast.IndexExpr:
		return recvType(v.X)
	case *ast.Ident:
		return v.Name
	}
	return "?"
}

func calleeName(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return calleeName(v.X) + "." + v.Sel.Name
	}
	return ""
}

func isLit(e ast.Expr) bool { _, ok := e.(*ast.BasicLit); return ok }

func scanFile(fset *token.FileSet, f *ast.File, rel, module string) *fileInfo {
	fi := &fileInfo{rel: rel, wall: map[string]int{}}
	imports := map[string]string{}
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		name := importName(p)
		if im.Name != nil {
			name = im.Name.Name
		}
		imports[name] = p
	}
	hasCSV := slices.Contains(mapValues(imports), "encoding/csv")
	dir := path.Dir(rel)
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		name, key := fd.Name.Name, fd.Name.Name
		if fd.Recv != nil && len(fd.Recv.List) > 0 {
			t := recvType(fd.Recv.List[0].Type)
			name, key = "("+t+")."+name, t+"."+name
		}
		n := &fnode{dir: dir, key: key, file: rel, exported: fd.Name.IsExported()}
		fi.nodes = append(fi.nodes, n)
		if authzRe.MatchString(fd.Name.Name) && fd.Name.IsExported() && returnsBoolOrError(fd) {
			fi.own = append(fi.own, ScanRow{File: rel, Line: fset.Position(fd.Pos()).Line, Func: name, Class: ClassAuthzName,
				Detail: "function named like an access decision, returns " + resultName(fd)})
		}
		ast.Inspect(fd.Body, func(x ast.Node) bool {
			switch v := x.(type) {
			case *ast.CallExpr:
				line := fset.Position(v.Pos()).Line
				cn := calleeName(v.Fun)
				base := cn[strings.LastIndex(cn, ".")+1:]
				if wallRe.MatchString(base) || cn == "hmac.Equal" {
					if old, seen := fi.wall[name]; !seen || line < old {
						fi.wall[name] = line
					}
				}
				if id, ok := v.Fun.(*ast.Ident); ok && id.Name == "make" && len(v.Args) >= 2 {
					if be, ok := v.Args[1].(*ast.BinaryExpr); ok && be.Op == token.MUL && !(isLit(be.X) && isLit(be.Y)) {
						fi.own = append(fi.own, ScanRow{File: rel, Line: line, Func: name, Class: ClassAllocMul, Detail: "make with a product length"})
					}
				}
				if sel, ok := v.Fun.(*ast.SelectorExpr); ok && hasCSV && (sel.Sel.Name == "Write" || sel.Sel.Name == "WriteAll") {
					fi.own = append(fi.own, ScanRow{File: rel, Line: line, Func: name, Class: ClassCSV, Detail: "csv writer " + sel.Sel.Name + " in a file importing encoding/csv"})
				}
			case *ast.SelectorExpr:
				if id, ok := v.X.(*ast.Ident); ok && imports[id.Name] != "" {
					if ip := imports[id.Name]; strings.HasPrefix(ip, module+"/") {
						n.refs = append(n.refs, ref{strings.TrimPrefix(ip, module+"/"), v.Sel.Name})
					}
				} else {
					n.refs = append(n.refs, ref{"", v.Sel.Name})
				}
			case *ast.Ident:
				n.refs = append(n.refs, ref{dir, v.Name})
			}
			return true
		})
	}
	return fi
}

func mapValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func returnsBoolOrError(fd *ast.FuncDecl) bool { return resultName(fd) != "" }

func resultName(fd *ast.FuncDecl) string {
	if fd.Type.Results == nil || len(fd.Type.Results.List) == 0 {
		return ""
	}
	last := fd.Type.Results.List[len(fd.Type.Results.List)-1]
	if id, ok := last.Type.(*ast.Ident); ok && (id.Name == "bool" || id.Name == "error") {
		return id.Name
	}
	return ""
}

// reachable is the name-based forward walk of tools/sinkinv (scan.go): from the
// exported functions of the entry packages, following calls by name.
func reachable(nodes []*fnode) map[string]bool {
	byName := map[string][]*fnode{}
	byMethod := map[string][]*fnode{}
	for _, n := range nodes {
		if i := strings.LastIndex(n.key, "."); i >= 0 {
			byMethod[n.key[i+1:]] = append(byMethod[n.key[i+1:]], n)
		} else {
			byName[n.dir+"|"+n.key] = append(byName[n.dir+"|"+n.key], n)
		}
	}
	seen := map[*fnode]bool{}
	var queue []*fnode
	for _, n := range nodes {
		for _, e := range entryDirs {
			if n.exported && (n.dir == e || strings.HasPrefix(n.dir, e+"/")) {
				seen[n] = true
				queue = append(queue, n)
				break
			}
		}
	}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for _, r := range n.refs {
			var next []*fnode
			if r.dir == "" {
				next = byMethod[r.name]
			} else {
				next = append(byName[r.dir+"|"+r.name], byMethod[r.name]...)
			}
			for _, m := range next {
				if !seen[m] {
					seen[m] = true
					queue = append(queue, m)
				}
			}
		}
	}
	out := map[string]bool{}
	for n := range seen {
		name := n.key
		if i := strings.LastIndex(name, "."); i >= 0 {
			name = "(" + name[:i] + ")." + name[i+1:]
		}
		out[n.file+"|"+name] = true
	}
	return out
}
