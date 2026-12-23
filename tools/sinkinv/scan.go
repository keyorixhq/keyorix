package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Row is one sink call site found by the syntax-only scan.
type Row struct {
	File   string
	Line   int
	Func   string
	Class  string
	Detail string
	Reach  bool
}

// entryDirs are the packages whose exported functions stand in for "a
// request handler or a parser"; the same set scripts/fuzzing/sinkmap uses.
var entryDirs = []string{"server/http", "server/grpc", "server/middleware", "internal/backupfmt", "internal/config"}

var skipDir = map[string]bool{".git": true, "web": true, "node_modules": true, "vendor": true, "testdata": true, ".scratch": true, "tmp": true}

var secretName = regexp.MustCompile(`(?i)token|secret|mac|hash|passw|sig|digest|key|nonce|otp`)

type fnode struct {
	dir, key, file string
	exported       bool
	refs           []ref
	name           string // display form, same as Row.Func
	start, end     int    // line extent of the declaration
}

type ref struct {
	dir, name string // dir=="" means "a method of that name in any package"
}

// Scan walks root (one module, nested modules skipped) and returns the sink
// inventory sorted by file and line.
func Scan(root, module string) ([]Row, error) {
	rows, _, err := ScanAll(root, module)
	return rows, err
}

// ScanAll is Scan plus the per-function view (extent, display name and the
// nearest entry function that reaches it) that the never-reached map joins
// with coverage. Scan and ScanAll share one walk; nothing is duplicated.
func ScanAll(root, module string) ([]Row, []Func, error) {
	fset := token.NewFileSet()
	var rows []Row
	var nodes []*fnode
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			if skipDir[d.Name()] || (rel != "." && fileExists(filepath.Join(p, "go.mod"))) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || strings.HasPrefix(filepath.ToSlash(rel), "tools/sinkinv/") {
			return nil // the inventory does not list itself: its own edits would move every row
		}
		f, perr := parser.ParseFile(fset, p, nil, parser.ParseComments)
		if perr != nil {
			return nil // unparsable file: not part of a buildable tree
		}
		r, n := scanFile(fset, f, filepath.ToSlash(rel), module)
		if ast.IsGenerated(f) {
			r = nil // generated code stays in the call graph but is not a harness target
		}
		rows, nodes = append(rows, r...), append(nodes, n...)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	info := reachInfo(nodes)
	reach := map[string]bool{}
	var funcs []Func
	for _, n := range nodes {
		f := Func{File: n.file, Dir: n.dir, Name: n.name, Start: n.start, End: n.end}
		if r, ok := info[n]; ok {
			f.Reach, f.Entry, f.Depth = true, r.entry.file+"|"+r.entry.name, r.depth
			reach[n.file+"|"+n.name] = true
		}
		funcs = append(funcs, f)
	}
	for i := range rows {
		rows[i].Reach = reach[rows[i].File+"|"+rows[i].Func]
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].File != rows[j].File {
			return rows[i].File < rows[j].File
		}
		if rows[i].Line != rows[j].Line {
			return rows[i].Line < rows[j].Line
		}
		return rows[i].Class < rows[j].Class
	})
	sort.SliceStable(funcs, func(i, j int) bool {
		if funcs[i].File != funcs[j].File {
			return funcs[i].File < funcs[j].File
		}
		return funcs[i].Start < funcs[j].Start
	})
	return rows, funcs, nil
}

// Func is one declared function or method with its extent and entry reach.
// Entry is "file|name" of the nearest entry-package function whose name-based
// forward walk reaches it (Depth hops; 0 = it is itself an entry function).
type Func struct {
	File, Dir, Name string
	Start, End      int
	Reach           bool
	Entry           string
	Depth           int
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func importName(path string) string {
	parts := strings.Split(path, "/")
	n := parts[len(parts)-1]
	if regexp.MustCompile(`^v\d+$`).MatchString(n) && len(parts) > 1 {
		n = parts[len(parts)-2]
	}
	if i := strings.Index(n, ".v"); i > 0 {
		n = n[:i]
	}
	return n
}

func scanFile(fset *token.FileSet, f *ast.File, rel, module string) ([]Row, []*fnode) {
	imports := map[string]string{}
	tmpl := ""
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		name := importName(p)
		if im.Name != nil {
			name = im.Name.Name
		}
		imports[name] = p
		if p == "text/template" || p == "html/template" {
			tmpl = p
		}
	}
	dir := filepath.ToSlash(filepath.Dir(rel))
	var rows []Row
	var nodes []*fnode
	visit := func(fn string, body ast.Node, n *fnode) {
		ast.Inspect(body, func(x ast.Node) bool {
			switch v := x.(type) {
			case *ast.CallExpr:
				if class, detail := classify(imports, tmpl, v); class != "" {
					rows = append(rows, Row{File: rel, Line: fset.Position(v.Pos()).Line, Func: fn, Class: class, Detail: detail})
				}
			case *ast.SelectorExpr:
				if n == nil {
					return true
				}
				if id, ok := v.X.(*ast.Ident); ok && imports[id.Name] != "" {
					if ip := imports[id.Name]; strings.HasPrefix(ip, module+"/") {
						n.refs = append(n.refs, ref{strings.TrimPrefix(ip, module+"/"), v.Sel.Name})
					}
				} else {
					n.refs = append(n.refs, ref{"", v.Sel.Name})
				}
			case *ast.Ident:
				if n != nil {
					n.refs = append(n.refs, ref{dir, v.Name})
				}
			}
			return true
		})
	}
	for _, d := range f.Decls {
		switch v := d.(type) {
		case *ast.FuncDecl:
			if v.Body == nil {
				continue
			}
			name, key := v.Name.Name, v.Name.Name
			if v.Recv != nil && len(v.Recv.List) > 0 {
				t := recvType(v.Recv.List[0].Type)
				name, key = "("+t+")."+name, t+"."+name
			}
			n := &fnode{dir: dir, key: key, file: rel, exported: v.Name.IsExported(), name: name,
				start: fset.Position(v.Pos()).Line, end: fset.Position(v.End()).Line}
			nodes = append(nodes, n)
			visit(name, v.Body, n)
		case *ast.GenDecl:
			visit("<package-level>", v, nil)
		}
	}
	return rows, nodes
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

type reached struct {
	entry *fnode
	depth int
}

// reachInfo does a name-based forward walk (breadth first, so the recorded
// entry is the nearest one) from the exported functions of the entry packages.
// Method calls resolve by name across all packages, so the result
// over-approximates; the walk is syntax only (no go/types).
func reachInfo(nodes []*fnode) map[*fnode]reached {
	byName := map[string][]*fnode{}   // dir|name for plain functions
	byMethod := map[string][]*fnode{} // method name, any package
	for _, n := range nodes {
		if i := strings.LastIndex(n.key, "."); i >= 0 {
			byMethod[n.key[i+1:]] = append(byMethod[n.key[i+1:]], n)
		} else {
			byName[n.dir+"|"+n.key] = append(byName[n.dir+"|"+n.key], n)
		}
	}
	seen := map[*fnode]reached{}
	var queue []*fnode
	for _, n := range nodes {
		for _, e := range entryDirs {
			if n.exported && (n.dir == e || strings.HasPrefix(n.dir, e+"/")) {
				seen[n] = reached{n, 0}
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
				if _, ok := seen[m]; !ok {
					seen[m] = reached{seen[n].entry, seen[n].depth + 1}
					queue = append(queue, m)
				}
			}
		}
	}
	return seen
}
