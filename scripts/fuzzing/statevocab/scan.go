package main

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/tools/go/packages"
)

// minBlockConsts is the number of constants of one type that one const block
// needs before the type counts as enum-like.
const minBlockConsts = 3

// Const is one named constant of an enum-like type.
type Const struct {
	Name string `json:"name"`
	// Value is the constant's value as the type checker prints it (a quoted
	// string or a decimal number).
	Value string `json:"value"`
	File  string `json:"file"`
	Line  int    `json:"line"`
	// Uses counts references to the constant outside its own declaration,
	// across every loaded package. Zero means unreferenced. For a string
	// field it counts assignments and comparisons of the value.
	Uses int `json:"uses"`
	// Assigned counts the sites that store this value.
	Assigned int `json:"assigned"`
	// Declared is set for a string-field value that the field's own comment
	// lists (a | b | c).
	Declared bool `json:"declared,omitempty"`
}

// EnumType is a named integer or string type with at least minBlockConsts
// constants in one const block.
type EnumType struct {
	Key string `json:"key"` // import path + "." + name; "field:" + owner + "." + field for a string field
	// Origin is "typed" for a named integer or string type, "string-field" for
	// a plain string Status/State field whose vocabulary is the comment list
	// plus the values the code assigns and compares.
	Origin string  `json:"origin"`
	Pkg    string  `json:"pkg"`
	Name   string  `json:"name"`
	Basic  string  `json:"basic"`
	File   string  `json:"file"`
	Line   int     `json:"line"`
	Consts []Const `json:"consts"`
}

// Site is one place where a value of an enum-like type is stored into a field
// or a variable.
type Site struct {
	Type   string `json:"type"`   // EnumType.Key
	Target string `json:"target"` // "Owner.Field", "pkg.Var" or "local Name"
	Kind   string `json:"kind"`   // assign | define | decl | init
	File   string `json:"file"`
	Line   int    `json:"line"`
	Func   string `json:"func"`
	// Value is the assigned constant's name, "<lit>" for an untyped literal
	// converted to the type, or "<expr>" for anything computed.
	Value string `json:"value"`
	// Guard is the simple condition the site sits under, "" when none.
	Guard string `json:"guard,omitempty"`
	// From lists the values an enclosing `if X == C` / `case C` on the same
	// target restricts the site to; empty means no from-state is known.
	From []string `json:"from,omitempty"`
}

// StateVar is a field or package variable that holds an enum-like type and is
// assigned somewhere.
type StateVar struct {
	Type        string   `json:"type"`
	Target      string   `json:"target"`
	Values      int      `json:"values"`      // constants the type declares
	Assignments int      `json:"assignments"` // sites storing into it
	Assigned    []string `json:"assigned"`    // distinct constants stored, sorted
}

// Result is the whole scan.
type Result struct {
	Types     []EnumType `json:"types"`
	Sites     []Site     `json:"sites"`
	StateVars []StateVar `json:"state_vars"`
	// LocalSites counts sites that store into function-local variables; they
	// are listed in Sites but are not state variables.
	LocalSites int `json:"local_sites"`
	// Comparison is set by the caller when a comparison TSV was given.
	Comparison *Comparison `json:"comparison,omitempty"`
	// UnresolvedUpdates lists gorm Update calls on a status or state column
	// whose model could not be resolved; their values are not in Sites.
	UnresolvedUpdates []string `json:"unresolved_updates,omitempty"`
	// BelowThreshold lists state-named string fields whose vocabulary has
	// fewer than minBlockConsts values ("key=N"); they are not scanned further.
	BelowThreshold []string `json:"below_threshold,omitempty"`
	LoadErrors     []string `json:"load_errors,omitempty"`
}

// Config selects what to scan.
type Config struct {
	Dir      string   // module root; paths in the output are relative to it
	Patterns []string // go list patterns, default ./...
	Env      []string
}

// Scan loads the packages with full type information and extracts the enum
// vocabulary and every assignment site.
func Scan(cfg Config) (*Result, error) {
	if len(cfg.Patterns) == 0 {
		cfg.Patterns = []string{"./..."}
	}
	mode := packages.NeedName | packages.NeedFiles | packages.NeedImports |
		packages.NeedTypes | packages.NeedSyntax | packages.NeedTypesInfo
	pkgs, err := packages.Load(&packages.Config{Mode: mode, Dir: cfg.Dir, Env: cfg.Env}, cfg.Patterns...)
	if err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(cfg.Dir)
	if err != nil {
		return nil, err
	}
	s := &scanner{
		root: abs, types: map[string]*EnumType{}, uses: map[string]int{},
		declared: map[string]map[string]bool{}, observed: map[string]map[string]*observation{},
		columns: map[string]string{},
	}
	res := &Result{}
	for _, p := range pkgs {
		for _, e := range p.Errors {
			res.LoadErrors = append(res.LoadErrors, e.Error())
		}
	}
	sort.Strings(res.LoadErrors)
	sort.Slice(pkgs, func(i, j int) bool { return pkgs[i].PkgPath < pkgs[j].PkgPath })
	for _, p := range pkgs {
		s.collectTypes(p)
	}
	for _, p := range pkgs {
		s.collectSites(p)
	}
	s.finish(res)
	return res, nil
}

type scanner struct {
	root  string
	types map[string]*EnumType
	uses  map[string]int // const key -> references outside its declaration
	sites []Site
	// declared and observed hold the vocabulary of string fields, by type key.
	declared   map[string]map[string]bool
	observed   map[string]map[string]*observation
	columns    map[string]string // owner key + "|" + column -> string-field type key
	unresolved []unresolvedUpdate
}

// unresolvedUpdate is a status/state Update whose model could not be read from
// the call chain; finish tries to attribute it by value.
type unresolvedUpdate struct {
	file, col, val, fn string
	line               int
	from               []string
}

// observation is one value seen for a string field in code.
type observation struct {
	file     string
	line     int
	compared int
}

// stateFieldName matches the field names treated as state holders.
var stateFieldName = regexp.MustCompile(`(Status|State)$`)

// stateColumn matches the gorm column names of those fields.
var stateColumn = regexp.MustCompile(`(^|_)(status|state)$`)

// commentUnion finds `a | b | c` value lists in a field comment.
var commentUnion = regexp.MustCompile(`[a-z][a-z0-9_]*(?:\s*\|\s*[a-z][a-z0-9_]*)+`)

var whereEq = regexp.MustCompile(`^\s*"?([a-z_]+)"?\s*=\s*\?\s*$`)

func snake(s string) string {
	var b strings.Builder
	for i, r := range s {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				b.WriteByte('_')
			}
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (s *scanner) rel(fset *token.FileSet, pos token.Pos) (string, int) {
	p := fset.Position(pos)
	r, err := filepath.Rel(s.root, p.Filename)
	if err != nil {
		r = p.Filename
	}
	return filepath.ToSlash(r), p.Line
}

func typeKey(t types.Type) string {
	n, ok := types.Unalias(t).(*types.Named)
	if !ok || n.Obj().Pkg() == nil {
		return ""
	}
	return n.Obj().Pkg().Path() + "." + n.Obj().Name()
}

func isEnumBasic(t types.Type) (string, bool) {
	b, ok := t.Underlying().(*types.Basic)
	if !ok {
		return "", false
	}
	if b.Info()&(types.IsInteger|types.IsString) == 0 {
		return "", false
	}
	return b.Name(), true
}

func isGenerated(f *ast.File) bool { return ast.IsGenerated(f) }

func isTestFile(name string) bool { return strings.HasSuffix(name, "_test.go") }

// collectTypes finds the enum-like types declared in p: a named integer or
// string type with at least minBlockConsts constants in one const block.
func (s *scanner) collectTypes(p *packages.Package) {
	if p.TypesInfo == nil {
		return
	}
	for _, f := range p.Syntax {
		file, _ := s.rel(p.Fset, f.Pos())
		if isTestFile(file) || isGenerated(f) {
			continue
		}
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			perType := map[string][]*types.Const{}
			for _, sp := range gd.Specs {
				vs := sp.(*ast.ValueSpec)
				for _, id := range vs.Names {
					c, ok := p.TypesInfo.Defs[id].(*types.Const)
					if !ok || id.Name == "_" {
						continue
					}
					if k := typeKey(c.Type()); k != "" {
						perType[k] = append(perType[k], c)
					}
				}
			}
			for k, cs := range perType {
				if len(cs) < minBlockConsts || s.types[k] != nil {
					continue
				}
				named := cs[0].Type().(*types.Named)
				basic, ok := isEnumBasic(named)
				if !ok || named.Obj().Pkg() != p.Types {
					continue
				}
				tf, tl := s.rel(p.Fset, named.Obj().Pos())
				s.types[k] = &EnumType{Key: k, Origin: "typed", Pkg: p.PkgPath, Name: named.Obj().Name(), Basic: basic, File: tf, Line: tl}
			}
		}
	}
	s.collectStringFields(p)
	// The vocabulary is every constant of the type in the package scope, not
	// only the qualifying block.
	scope := p.Types.Scope()
	for _, name := range scope.Names() {
		c, ok := scope.Lookup(name).(*types.Const)
		if !ok || name == "_" {
			continue
		}
		et := s.types[typeKey(c.Type())]
		if et == nil {
			continue
		}
		f, l := s.rel(p.Fset, c.Pos())
		et.Consts = append(et.Consts, Const{Name: name, Value: c.Val().ExactString(), File: f, Line: l})
	}
}

// collectStringFields registers every plain-string struct field named like a
// state holder, with the value list its comment declares.
func (s *scanner) collectStringFields(p *packages.Package) {
	for _, f := range p.Syntax {
		file, _ := s.rel(p.Fset, f.Pos())
		if isTestFile(file) || isGenerated(f) {
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			ts, ok := n.(*ast.TypeSpec)
			if !ok {
				return true
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				return true
			}
			owner := p.PkgPath + "." + ts.Name.Name
			for _, fld := range st.Fields.List {
				bt, ok := p.TypesInfo.TypeOf(fld.Type).(*types.Basic)
				if !ok || bt.Kind() != types.String {
					continue
				}
				for _, id := range fld.Names {
					if !stateFieldName.MatchString(id.Name) {
						continue
					}
					key := "field:" + owner + "." + id.Name
					fl, ln := s.rel(p.Fset, id.Pos())
					s.types[key] = &EnumType{Key: key, Origin: "string-field", Pkg: p.PkgPath,
						Name: ts.Name.Name + "." + id.Name, Basic: "string", File: fl, Line: ln}
					s.columns[owner+"|"+snake(id.Name)] = key
					s.declared[key] = map[string]bool{}
					var text string
					if fld.Doc != nil {
						text += fld.Doc.Text() + " "
					}
					if fld.Comment != nil {
						text += fld.Comment.Text()
					}
					best := ""
					for _, m := range commentUnion.FindAllString(strings.Join(strings.Fields(text), " "), -1) {
						if len(m) > len(best) {
							best = m
						}
					}
					for v := range strings.SplitSeq(best, "|") {
						if v = strings.TrimSpace(v); v != "" {
							s.declared[key][v] = true
						}
					}
				}
			}
			return true
		})
	}
}

// constKey identifies a constant across packages, whose type-checked objects
// differ (one per importing package).
func constKey(c *types.Const) string {
	if c.Pkg() == nil {
		return ""
	}
	return c.Pkg().Path() + "." + c.Name()
}

// collectSites records every assignment site and counts constant references.
func (s *scanner) collectSites(p *packages.Package) {
	info := p.TypesInfo
	if info == nil {
		return
	}
	for _, obj := range info.Uses {
		if c, ok := obj.(*types.Const); ok && s.types[typeKey(c.Type())] != nil {
			s.uses[constKey(c)]++
		}
	}
	for _, f := range p.Syntax {
		file, _ := s.rel(p.Fset, f.Pos())
		if isTestFile(file) || isGenerated(f) {
			continue
		}
		v := &visitor{s: s, p: p}
		ast.Inspect(f, v.visit)
	}
}

type visitor struct {
	s     *scanner
	p     *packages.Package
	stack []ast.Node
}

func (v *visitor) visit(n ast.Node) bool {
	if n == nil {
		v.stack = v.stack[:len(v.stack)-1]
		return true
	}
	v.stack = append(v.stack, n)
	switch x := n.(type) {
	case *ast.AssignStmt:
		if x.Tok != token.ASSIGN && x.Tok != token.DEFINE {
			return true
		}
		kind := "assign"
		if x.Tok == token.DEFINE {
			kind = "define"
		}
		for i, lhs := range x.Lhs {
			var rhs ast.Expr
			if len(x.Rhs) == len(x.Lhs) {
				rhs = x.Rhs[i]
			}
			v.site(lhs, rhs, kind, x.Pos())
		}
	case *ast.ValueSpec:
		for i, id := range x.Names {
			var rhs ast.Expr
			if len(x.Values) == len(x.Names) {
				rhs = x.Values[i]
			}
			if id.Name != "_" && len(x.Values) > 0 {
				v.site(id, rhs, "decl", id.Pos())
			}
		}
	case *ast.CompositeLit:
		v.compositeLit(x)
	case *ast.BinaryExpr:
		if x.Op == token.EQL || x.Op == token.NEQ {
			v.compare(x.X, x.Y)
			v.compare(x.Y, x.X)
		}
	case *ast.CaseClause:
		if sw := v.enclosingSwitch(len(v.stack) - 1); sw != nil && sw.Tag != nil {
			for _, e := range x.List {
				v.compare(sw.Tag, e)
			}
		}
	case *ast.CallExpr:
		v.update(x)
	}
	return true
}

func (v *visitor) compositeLit(x *ast.CompositeLit) {
	owner := typeKey(deref(v.p.TypesInfo.TypeOf(x)))
	for _, el := range x.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		fv, ok := v.p.TypesInfo.Uses[key].(*types.Var)
		if !ok || !fv.IsField() {
			continue
		}
		k := typeKey(fv.Type())
		if v.s.types[k] == nil || v.s.types[k].Origin != "typed" {
			k = "field:" + owner + "." + key.Name
		}
		if v.s.types[k] != nil {
			v.record(k, shortOwner(owner)+"."+key.Name, "init", kv.Value, kv.Pos(), nil, "")
		}
	}
}

func deref(t types.Type) types.Type {
	if t == nil {
		return nil
	}
	t = types.Unalias(t)
	if p, ok := t.Underlying().(*types.Pointer); ok {
		return types.Unalias(p.Elem())
	}
	return t
}

func shortOwner(key string) string {
	if key == "" {
		return "?"
	}
	return key
}

// fieldOwner is the struct type that declares the selected field, following
// embedded structs.
func fieldOwner(sel *types.Selection) string {
	t := deref(sel.Recv())
	idx := sel.Index()
	for _, i := range idx[:len(idx)-1] {
		st, ok := t.Underlying().(*types.Struct)
		if !ok {
			return ""
		}
		t = deref(st.Field(i).Type())
	}
	return typeKey(t)
}

// subject resolves the state holder an expression denotes: the type key of the
// vocabulary it holds, and the target name. Both are "" when it holds none.
func (v *visitor) subject(e ast.Expr) (key, target string) {
	info := v.p.TypesInfo
	if t := info.TypeOf(e); t != nil {
		if k := typeKey(t); k != "" && v.s.types[k] != nil && v.s.types[k].Origin == "typed" {
			key = k
		}
	}
	switch l := ast.Unparen(e).(type) {
	case *ast.SelectorExpr:
		if sel := info.Selections[l]; sel != nil && sel.Kind() == types.FieldVal {
			owner := fieldOwner(sel)
			if key == "" {
				if sk := "field:" + owner + "." + l.Sel.Name; v.s.types[sk] != nil {
					key = sk
				}
			}
			return key, shortOwner(owner) + "." + l.Sel.Name
		}
		if obj, ok := info.Uses[l.Sel].(*types.Var); ok && obj.Pkg() != nil {
			return key, obj.Pkg().Path() + "." + obj.Name() // qualified package var
		}
	case *ast.Ident:
		if vr, ok := info.ObjectOf(l).(*types.Var); ok && vr.Pkg() != nil {
			if vr.Parent() == vr.Pkg().Scope() {
				return key, vr.Pkg().Path() + "." + vr.Name()
			}
			return key, "local " + vr.Name()
		}
	}
	return key, "<expr>"
}

// site handles a store of rhs into lhs when lhs holds a state vocabulary.
func (v *visitor) site(lhs, rhs ast.Expr, kind string, pos token.Pos) {
	key, target := v.subject(lhs)
	if key == "" {
		return
	}
	guard, from := v.guardFor(lhs, key)
	v.record(key, target, kind, rhs, pos, from, guard)
}

func (v *visitor) record(key, target, kind string, rhs ast.Expr, pos token.Pos, from []string, guard string) {
	file, line := v.s.rel(v.p.Fset, pos)
	val := v.value(rhs, key)
	v.s.sites = append(v.s.sites, Site{
		Type: key, Target: target, Kind: kind, File: file, Line: line,
		Func: v.funcName(), Value: val, Guard: guard, From: from,
	})
	v.s.observe(key, val, file, line, false)
}

// observe notes a string-field value seen in code (typed enums are covered by
// their declared constants).
func (s *scanner) observe(key, val, file string, line int, compared bool) {
	if s.types[key] == nil || s.types[key].Origin != "string-field" || strings.HasPrefix(val, "<") {
		return
	}
	m := s.observed[key]
	if m == nil {
		m = map[string]*observation{}
		s.observed[key] = m
	}
	o := m[val]
	if o == nil {
		o = &observation{file: file, line: line}
		m[val] = o
	}
	if compared {
		o.compared++
	}
}

// compare notes `field == "value"` reads of a string-field vocabulary.
func (v *visitor) compare(fld, val ast.Expr) {
	key, _ := v.subject(fld)
	if key == "" || v.s.types[key].Origin != "string-field" {
		return
	}
	if name := v.constName(val, key); name != "" {
		file, line := v.s.rel(v.p.Fset, val.Pos())
		v.s.observe(key, name, file, line, true)
	}
}

// value names the constant stored: the constant's identifier for a typed enum,
// its string value for a string field; "<lit>" for an untyped literal stored
// into a typed enum and "<expr>" for anything computed.
func (v *visitor) value(rhs ast.Expr, key string) string {
	if rhs == nil {
		return "<expr>"
	}
	if name := v.constName(rhs, key); name != "" {
		return name
	}
	if tv, ok := v.p.TypesInfo.Types[rhs]; ok && tv.Value != nil {
		return "<lit>"
	}
	return "<expr>"
}

// constName returns the value name of e when it is a constant of the
// vocabulary key, else "".
func (v *visitor) constName(e ast.Expr, key string) string {
	if et := v.s.types[key]; et != nil && et.Origin == "string-field" {
		if tv, ok := v.p.TypesInfo.Types[e]; ok && tv.Value != nil && tv.Value.Kind() == constant.String {
			return constant.StringVal(tv.Value)
		}
		return ""
	}
	var id *ast.Ident
	switch x := ast.Unparen(e).(type) {
	case *ast.Ident:
		id = x
	case *ast.SelectorExpr:
		id = x.Sel
	default:
		return ""
	}
	if c, ok := v.p.TypesInfo.Uses[id].(*types.Const); ok && typeKey(c.Type()) == key {
		return c.Name()
	}
	return ""
}

func (v *visitor) funcName() string {
	name := "<init>"
	lits := 0
	for _, n := range v.stack {
		switch f := n.(type) {
		case *ast.FuncDecl:
			name = f.Name.Name
			if f.Recv != nil && len(f.Recv.List) == 1 {
				name = recvName(f.Recv.List[0].Type) + "." + name
			}
		case *ast.FuncLit:
			lits++
		}
	}
	if lits > 0 && name != "<init>" {
		name += ".func" + strconv.Itoa(lits)
	}
	return name
}

func recvName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.StarExpr:
		return recvName(x.X)
	case *ast.IndexExpr:
		return recvName(x.X)
	case *ast.IndexListExpr:
		return recvName(x.X)
	case *ast.Ident:
		return x.Name
	}
	return "?"
}

// guardFor finds the simple `if X == C` or `switch X { case C: }` around the
// current node whose X prints the same as lhs.
func (v *visitor) guardFor(lhs ast.Expr, key string) (string, []string) {
	want := exprString(lhs)
	var parts, from []string
	for i := len(v.stack) - 2; i >= 0; i-- {
		child := v.stack[i+1]
		switch n := v.stack[i].(type) {
		case *ast.IfStmt:
			if child != ast.Node(n.Body) {
				continue
			}
			for _, c := range conjuncts(n.Cond) {
				be, ok := ast.Unparen(c).(*ast.BinaryExpr)
				if !ok || (be.Op != token.EQL && be.Op != token.NEQ) {
					continue
				}
				x, y := be.X, be.Y
				if exprString(y) == want {
					x, y = y, x
				}
				if exprString(x) != want {
					continue
				}
				if name := v.constName(y, key); name != "" {
					parts = append(parts, want+" "+be.Op.String()+" "+name)
					if be.Op == token.EQL {
						from = append(from, name)
					}
				}
			}
		case *ast.CaseClause:
			sw := v.enclosingSwitch(i)
			if sw == nil || sw.Tag == nil || exprString(sw.Tag) != want {
				continue
			}
			var names []string
			for _, e := range n.List {
				if name := v.constName(e, key); name != "" {
					names = append(names, name)
				}
			}
			if len(names) > 0 {
				parts = append(parts, "case "+strings.Join(names, ", "))
				from = append(from, names...)
			}
		}
	}
	sort.Strings(from)
	return strings.Join(parts, " && "), from
}

func (v *visitor) enclosingSwitch(caseIdx int) *ast.SwitchStmt {
	for j := caseIdx - 1; j >= 0; j-- {
		if sw, ok := v.stack[j].(*ast.SwitchStmt); ok {
			return sw
		}
	}
	return nil
}

func conjuncts(e ast.Expr) []ast.Expr {
	if be, ok := ast.Unparen(e).(*ast.BinaryExpr); ok && be.Op == token.LAND {
		return append(conjuncts(be.X), conjuncts(be.Y)...)
	}
	return []ast.Expr{e}
}

func exprString(e ast.Expr) string {
	switch x := ast.Unparen(e).(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return exprString(x.X) + "." + x.Sel.Name
	case *ast.StarExpr:
		return "*" + exprString(x.X)
	case *ast.IndexExpr:
		return exprString(x.X) + "[...]"
	case *ast.CallExpr:
		return exprString(x.Fun) + "(...)"
	}
	return fmt.Sprintf("<%T>", e)
}

// update handles gorm Update/UpdateColumn/Updates calls that set a state or
// status column to a constant string:
//
//	db.Model(&T{}).Where("state = ?", "pending").Update("state", "active")
//
// The model comes from the Model call in the chain and the from-state from a
// `col = ?` Where call on the same column. A call whose model cannot be
// resolved is listed in UnresolvedUpdates instead of guessed.
func (v *visitor) update(call *ast.CallExpr) {
	fn, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return
	}
	type set struct{ col, val string }
	var sets []set
	str := func(e ast.Expr) (string, bool) {
		if tv, ok := v.p.TypesInfo.Types[e]; ok && tv.Value != nil && tv.Value.Kind() == constant.String {
			return constant.StringVal(tv.Value), true
		}
		return "", false
	}
	switch fn.Sel.Name {
	case "Update", "UpdateColumn":
		if len(call.Args) == 2 {
			if c, ok := str(call.Args[0]); ok && stateColumn.MatchString(c) {
				val, _ := str(call.Args[1])
				sets = append(sets, set{c, val})
			}
		}
	case "Updates", "UpdateColumns":
		if len(call.Args) == 1 {
			if cl, ok := call.Args[0].(*ast.CompositeLit); ok {
				for _, el := range cl.Elts {
					if kv, ok := el.(*ast.KeyValueExpr); ok {
						if c, ok := str(kv.Key); ok && stateColumn.MatchString(c) {
							val, _ := str(kv.Value)
							sets = append(sets, set{c, val})
						}
					}
				}
			}
		}
	}
	if len(sets) == 0 {
		return
	}
	var model types.Type
	type where struct{ col, val string }
	var wheres []where
	for e := fn.X; ; {
		c, ok := e.(*ast.CallExpr)
		if !ok {
			break
		}
		fs, ok := c.Fun.(*ast.SelectorExpr)
		if !ok {
			break
		}
		switch fs.Sel.Name {
		case "Model":
			if len(c.Args) > 0 && model == nil {
				model = deref(v.p.TypesInfo.TypeOf(c.Args[0]))
			}
		case "Where":
			if len(c.Args) == 2 {
				if q, ok := str(c.Args[0]); ok {
					if m := whereEq.FindStringSubmatch(q); m != nil {
						if val, ok := str(c.Args[1]); ok {
							wheres = append(wheres, where{m[1], val})
						}
					}
				}
			}
		}
		e = fs.X
	}
	file, line := v.s.rel(v.p.Fset, call.Pos())
	for _, st := range sets {
		key := ""
		if model != nil {
			key = v.s.columns[typeKey(model)+"|"+st.col]
		}
		var from []string
		var guard []string
		for _, w := range wheres {
			if w.col == st.col {
				from = append(from, w.val)
				guard = append(guard, st.col+" == "+w.val)
			}
		}
		sort.Strings(from)
		val := st.val
		if val == "" {
			val = "<expr>"
		}
		if key == "" {
			v.s.unresolved = append(v.s.unresolved, unresolvedUpdate{file: file, line: line, col: st.col, val: val, fn: v.funcName(), from: from})
			continue
		}
		v.s.sites = append(v.s.sites, Site{
			Type: key, Target: strings.TrimPrefix(key, "field:"), Kind: "update", File: file, Line: line,
			Func: v.funcName(), Value: val, Guard: strings.Join(guard, " && "), From: from,
		})
		v.s.observe(key, val, file, line, false)
	}
}

// attributeUnresolved gives an Update with no readable model to a vocabulary
// only when exactly one string field with that column declares the value in
// its comment list; the site is marked update-inferred. Everything else is
// listed as unresolved.
func (s *scanner) attributeUnresolved(res *Result) {
	for _, u := range s.unresolved {
		var cands []string
		for key, et := range s.types {
			if et.Origin != "string-field" || !strings.HasSuffix(key, "."+camel(u.col)) || !s.declared[key][u.val] {
				continue
			}
			cands = append(cands, key)
		}
		if len(cands) != 1 {
			res.UnresolvedUpdates = append(res.UnresolvedUpdates, fmt.Sprintf("%s:%d %s=%s", u.file, u.line, u.col, u.val))
			continue
		}
		guard := ""
		if len(u.from) > 0 {
			guard = u.col + " == " + strings.Join(u.from, "|")
		}
		s.sites = append(s.sites, Site{Type: cands[0], Target: strings.TrimPrefix(cands[0], "field:"), Kind: "update-inferred",
			File: u.file, Line: u.line, Func: u.fn, Value: u.val, Guard: guard, From: u.from})
		s.observe(cands[0], u.val, u.file, u.line, false)
	}
	sort.Strings(res.UnresolvedUpdates)
}

// camel is the inverse of snake for a column name: account_state -> AccountState.
func camel(col string) string {
	var b strings.Builder
	up := true
	for _, r := range col {
		if r == '_' {
			up = true
			continue
		}
		if up && r >= 'a' && r <= 'z' {
			r -= 'a' - 'A'
		}
		up = false
		b.WriteRune(r)
	}
	return b.String()
}

// finish sorts everything and derives the vocabularies and the state-variable
// list.
func (s *scanner) finish(res *Result) {
	s.attributeUnresolved(res)
	// Assemble the string-field vocabularies: the comment list plus every value
	// seen in code. A vocabulary of fewer than minBlockConsts values is not
	// enum-like and is dropped with its sites.
	for key, et := range s.types {
		if et.Origin != "string-field" {
			continue
		}
		vals := map[string]bool{}
		for v := range s.declared[key] {
			vals[v] = true
		}
		for v := range s.observed[key] {
			vals[v] = true
		}
		if len(vals) < minBlockConsts {
			res.BelowThreshold = append(res.BelowThreshold, fmt.Sprintf("%s=%d", strings.TrimPrefix(key, "field:"), len(vals)))
			delete(s.types, key)
			continue
		}
		for v := range vals {
			c := Const{Name: v, Value: strconv.Quote(v), File: et.File, Line: et.Line, Declared: s.declared[key][v]}
			if o := s.observed[key][v]; o != nil {
				c.File, c.Line, c.Uses = o.file, o.line, o.compared
			}
			et.Consts = append(et.Consts, c)
		}
	}
	sort.Strings(res.BelowThreshold)
	keep := s.sites[:0]
	for _, st := range s.sites {
		if s.types[st.Type] != nil {
			keep = append(keep, st)
		}
	}
	s.sites = keep

	assigned := map[string]int{}
	for _, st := range s.sites {
		assigned[st.Type+"|"+st.Value]++
	}
	for _, et := range s.types {
		for i := range et.Consts {
			c := &et.Consts[i]
			c.Assigned = assigned[et.Key+"|"+c.Name]
			if et.Origin == "typed" {
				c.Uses = s.uses[et.Pkg+"."+c.Name]
			} else {
				c.Uses += c.Assigned
			}
		}
		sort.Slice(et.Consts, func(i, j int) bool {
			a, b := et.Consts[i], et.Consts[j]
			if et.Origin == "string-field" {
				return a.Name < b.Name
			}
			if a.File != b.File {
				return a.File < b.File
			}
			return a.Line < b.Line
		})
		res.Types = append(res.Types, *et)
	}
	sort.Slice(res.Types, func(i, j int) bool { return res.Types[i].Key < res.Types[j].Key })

	sort.Slice(s.sites, func(i, j int) bool {
		a, b := s.sites[i], s.sites[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return a.Value < b.Value
	})
	res.Sites = s.sites

	type vk struct{ typ, target string }
	agg := map[vk]*StateVar{}
	seen := map[vk]map[string]bool{}
	for _, st := range res.Sites {
		if strings.HasPrefix(st.Target, "local ") || st.Target == "<expr>" {
			res.LocalSites++
			continue
		}
		k := vk{st.Type, st.Target}
		sv := agg[k]
		if sv == nil {
			sv = &StateVar{Type: st.Type, Target: st.Target, Values: len(s.types[st.Type].Consts)}
			agg[k] = sv
			seen[k] = map[string]bool{}
		}
		sv.Assignments++
		if strings.HasPrefix(st.Value, "<") || seen[k][st.Value] {
			continue
		}
		seen[k][st.Value] = true
		sv.Assigned = append(sv.Assigned, st.Value)
	}
	for _, sv := range agg {
		sort.Strings(sv.Assigned)
		res.StateVars = append(res.StateVars, *sv)
	}
	sort.Slice(res.StateVars, func(i, j int) bool {
		a, b := res.StateVars[i], res.StateVars[j]
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		return a.Target < b.Target
	})
}
