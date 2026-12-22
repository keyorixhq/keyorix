package sastemit

import (
	"go/ast"
	"path"
	"strconv"
	"strings"
)

// coverage answers "does a Fuzz function already mention this function" by
// name. For each package directory it collects every identifier and selector
// name reachable from a Fuzz* function through helpers defined in that
// directory's test files, plus the qualified names a Fuzz function uses from
// other module packages. It is a name match, not coverage: see the doc's
// "What the extractor does not know".
type coverage struct {
	module string
	funcs  map[string][]*testFunc // dir -> every function declared in that dir's test files
	// mentions: dir -> names a Fuzz function (or its helpers) uses there. The
	// key "" holds names a parity harness uses on any value (a method call on a
	// fixture object has no import qualifier to attribute it to a package).
	mentions map[string]map[string]bool
}

// parityDirs hold the allow/deny parity harnesses, whose entry points are Test
// functions driven by a sweep rather than Fuzz functions: every function they
// name counts as having a harness.
var parityDirs = map[string]bool{"server/authzdiff": true}

type testFunc struct {
	name   string
	idents map[string]bool
	calls  map[string]bool   // names that may be helpers in the same dir
	quals  map[string]string // selector name -> module dir of its qualifier
}

func newCoverage(module string) *coverage {
	return &coverage{module: module, funcs: map[string][]*testFunc{}, mentions: map[string]map[string]bool{}}
}

func (c *coverage) addTest(rel string, f *ast.File) {
	dir := path.Dir(rel)
	imports := map[string]string{}
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		name := importName(p)
		if im.Name != nil {
			name = im.Name.Name
		}
		imports[name] = p
	}
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		tf := &testFunc{name: fd.Name.Name, idents: map[string]bool{}, calls: map[string]bool{}, quals: map[string]string{}}
		ast.Inspect(fd.Body, func(x ast.Node) bool {
			switch v := x.(type) {
			case *ast.Ident:
				tf.idents[v.Name] = true
				tf.calls[v.Name] = true
			case *ast.SelectorExpr:
				tf.idents[v.Sel.Name] = true
				if id, ok := v.X.(*ast.Ident); ok {
					if ip := imports[id.Name]; strings.HasPrefix(ip, c.module+"/") {
						tf.quals[v.Sel.Name] = strings.TrimPrefix(ip, c.module+"/")
					}
				}
			}
			return true
		})
		c.funcs[dir] = append(c.funcs[dir], tf)
	}
}

// close resolves the helper closure of every Fuzz function.
func (c *coverage) close() {
	for dir, fs := range c.funcs {
		byName := map[string]*testFunc{}
		for _, f := range fs {
			byName[f.name] = f
		}
		seen := map[string]bool{}
		var queue []*testFunc
		for _, f := range fs {
			if strings.HasPrefix(f.name, "Fuzz") || parityDirs[dir] {
				seen[f.name] = true
				queue = append(queue, f)
			}
		}
		for len(queue) > 0 {
			f := queue[0]
			queue = queue[1:]
			c.note(dir, f.idents)
			if parityDirs[dir] {
				c.note("", f.idents) // dir "" is the global set
			}
			for sel, qd := range f.quals {
				c.note(qd, map[string]bool{sel: true})
			}
			for name := range f.calls {
				if h, ok := byName[name]; ok && !seen[name] {
					seen[name] = true
					queue = append(queue, h)
				}
			}
		}
	}
}

func (c *coverage) note(dir string, names map[string]bool) {
	m := c.mentions[dir]
	if m == nil {
		m = map[string]bool{}
		c.mentions[dir] = m
	}
	for n := range names {
		m[n] = true
	}
}

// covers reports whether a Fuzz function of the file's package names the
// function. fn is "Name" or "(Type).Name"; a method needs its type named too.
func (c *coverage) covers(file, fn string) bool {
	if strings.HasPrefix(fn, "<") {
		return false
	}
	name, typ := fn, ""
	if strings.HasPrefix(fn, "(") {
		var ok bool
		if typ, name, ok = strings.Cut(strings.TrimPrefix(fn, "("), ")."); !ok {
			return false
		}
	}
	if c.mentions[""][name] {
		return true // named by a parity harness
	}
	m := c.mentions[path.Dir(file)]
	return m != nil && m[name] && (typ == "" || m[typ])
}
