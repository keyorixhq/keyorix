// audit_description_error_echo_guard_test.go — the class behind KFZ-2026-206: an audit-event
// description must not carry the text of an error or a recovered panic value. A storage or
// driver error, a panic value, or an error from net/http, an SDK, SMTP or a parser can quote
// row data or input; an audit row is read by auditors, exported and forwarded to SIEMs. The
// operator log keeps the detail. Invariant: INV-CORE-audit-description-no-external-error-text.
package core

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

// auditEchoAllowed lists the sites where a description formats an error that is one of core's
// own errors with a fixed message written in internal/core (constants plus ids), or passes an
// error to a classifier that returns only fixed text. Key: "<file>:<function>:<source
// expression>" as the scan prints it; n is how many findings share that key (a second,
// different use of the same expression in the same function changes the count and fails). Every
// entry names the sentinel(s) and why no outside text can reach it. An entry that no longer
// matches its findings fails the test (stale allowlist).
var auditEchoAllowed = map[string]struct {
	n   int
	why string
}{
	"mfa_fips.go:(*KeyorixCore).auditTOTPUnavailable:ErrTOTPUnavailableInFIPSMode": {1,
		"the sentinel itself, errors.New constant in mfa_fips.go"},
	"mfa_reset.go:mfaResetTargetRefusal:refusal": {1,
		"ranges over the fixed list ErrMFAResetExternalIdentity/ErrMFAResetAccountBlocked/ErrMFAResetGlobalAdmin/ErrInsufficientAdminAuthority (errors.New of constants) and formats the matched sentinel, never err"},
	"mfa_reset.go:(*KeyorixCore).ApproveMFAReset:err": {1,
		"argument of the classifier mfaResetTargetRefusal, which returns only the fixed sentinel text above or \"\""},
	"mfa_reset.go:(*KeyorixCore).ApproveMFAReset:verr": {1,
		"validateMFAResetTarget returns only ErrMFAResetExternalIdentity or ErrMFAResetAccountBlocked (errors.New of constants)"},
	"secret_copy.go:(*KeyorixCore).CopySecret:err": {1,
		"argument of the classifier ClassifySecretReadDenial, which returns a SecretReadDenialReason constant"},
	"secret_read_denial.go:noteValueReadErr:err": {1,
		"argument of the classifier ClassifySecretReadDenial, which returns a SecretReadDenialReason constant"},
	"secret_render.go:(*KeyorixCore).stageRenderRef:err": {1,
		"argument of the classifier ClassifySecretReadDenial, which returns a SecretReadDenialReason constant"},
	"setup_consume.go:(*KeyorixCore).abandonInvitationAccept:cause": {2,
		"argument of the classifier invitationAcceptAuditCause, which returns one of two constants; the cause itself goes to log.Printf"},
	"rotation_executor.go:(*KeyorixCore).rotateOneSecret:rerr": {1,
		"the branch guarded by errors.Is(rerr, ErrRotatedValueStoredSecretDeleted): RotateSecret returns errRotatedValueStoredSecretDeleted unwrapped, whose text is an i18n constant plus the secret id and version number; every other rerr use in the function goes to the log"},
	"audit_seal.go:(*KeyorixCore).readAuditSeals:perr": {1,
		"parseAuditSeals returns only errAuditSealMalformed, bare or wrapped with a record sequence number"},
	"audit_checkpoint.go:(*KeyorixCore).WriteAuditCheckpoint:err": {1,
		"guarded by errors.Is(err, errAuditSignedStateTruncation), made only by refuseAuditStateTruncation: ErrAuditCheckpointRefused + errAuditSignedStateTruncation + a reason auditVerifyStateTruncation formats from constants and counts/ids"},
	"audit_verify_incremental.go:(*KeyorixCore).writeIncrementalCheckpointLocked:rerr": {1,
		"refuseAuditStateTruncation(reason): constants plus the auditVerifyStateTruncation reason (constants and counts/ids)"},
	"audit_verify_incremental.go:(*KeyorixCore).writeIncrementalCheckpointLocked:err": {1,
		"guarded by errors.Is(err, ErrAuditCheckpointRefused): every such error in core wraps constants, ids, counts, a stored key_version label, a chain-walk verdict (constants from internal/storage) or ErrAuditSealsUntrusted (signCheckpointUnder); none wraps a storage or driver error"},
}

// auditEchoFinding is one place where error or panic text reaches an audit description.
type auditEchoFinding struct {
	key  string // "<file>:<function>:<source expression>", the allowlist key
	pos  string // "<file>:<line>", for the failure message
	path string // the sink values it was reached through, nearest first, ending at the Description write
}

type auditEchoSite struct {
	expr ast.Expr
	fn   string // enclosing top-level function, "(*T).M" or "f"
}

// auditEchoScanner is a flow-insensitive, package-local taint scan over the non-test files of
// one type-checked package.
//
// Sinks are DERIVED, not listed. The scan starts from the value written to the Description
// field of any struct type named AuditEvent (a keyed or positional composite literal, or an
// assignment to x.Description) and expands every such value backwards:
//   - a parameter of a function declared in the package (or of a func literal bound to a local
//     variable) makes the matching argument of every call to that function a sink — this is how
//     writeAuditEvent, writeAuditEventFull, writeAuditEventFailed(Full), writeAuditEventDiff(On),
//     buildAuditEvent and every wrapper around them become sinks without being named here;
//   - a local variable or struct field makes every value assigned to it a sink (:=, =, +=,
//     var specs, keyed and positional composite literals, range statements, m[k] = v and
//     xs[i] = v); a variable of a type named Builder or Buffer makes every argument written
//     into it a sink (b.WriteString(x), b.Write*(x), fmt.Fprint*(&b, ...));
//   - a call to a function declared in the package makes its return values a sink.
//
// Only sub-expressions whose type can carry text are expanded: string, interfaces, and
// slices/arrays/maps/pointers of those. A bool or integer sub-expression (errors.Is(err, X),
// len(errs)) is not entered, and neither is a func literal's body.
//
// A sink value is a finding when it contains a sub-expression whose type implements error
// (err, wrapped errors, err.Error() via its receiver, a struct field of type error) or a call
// to the builtin recover (reached through the variable it was stored in).
//
// What it silently skips — each is a hole, not a judgement that the shape is safe:
//   - calls it cannot resolve to a declaration in this package: calls through an interface
//     method, a func-typed struct field or parameter, or a method value; and a parameter of a
//     func literal that is passed directly as an argument (its caller is outside the scan).
//     The last kind is listed (s.unbound) and each one must be reviewed in auditEchoUnbound;
//   - flow through a call to a function outside the package other than by its arguments and
//     receiver (a value stashed in a library object and read back later);
//   - error text that reaches a description only inside a value whose static type carries no
//     text: a struct holding an error formatted with %v, an error stored in a package-level
//     variable read elsewhere;
//   - other packages: an exported core API that takes a description is a sink here, but its
//     callers in server/http, server/grpc or cli are not scanned; audit rows written outside
//     internal/core (a different package building models.AuditEvent) are not scanned either;
//   - the Diff column and other AuditEvent fields: only Description is a base sink.
//
// It over-reports by design: a classifier that turns an error into a fixed word (errClass(err))
// is reported because err is visible inside its arguments; such a site belongs in the allowlist
// with a reason, or the classifier's result should be computed before the description.
type auditEchoScanner struct {
	fset      *token.FileSet
	info      *types.Info
	errorType *types.Interface

	params   map[types.Object]auditEchoParam  // parameter -> owning function and index
	calls    map[types.Object][]auditEchoCall // function object -> calls to it
	assigned map[types.Object][]auditEchoSite // variable or field -> values assigned to it
	returns  map[types.Object][]auditEchoSite // function object -> returned values
	unbound  []string                         // sink parameters of unbound func literals

	seen     map[ast.Expr]bool
	parent   map[ast.Expr]ast.Expr // sink value -> the sink value it was queued from
	current  ast.Expr              // the sink value being visited
	findings []auditEchoFinding
}

type auditEchoParam struct {
	owner    types.Object
	index    int
	variadic bool
	fn       string
}

type auditEchoCall struct {
	call *ast.CallExpr
	fn   string
}

func newAuditEchoScanner(fset *token.FileSet, info *types.Info) *auditEchoScanner {
	return &auditEchoScanner{
		fset:      fset,
		info:      info,
		errorType: types.Universe.Lookup("error").Type().Underlying().(*types.Interface),
		params:    map[types.Object]auditEchoParam{},
		calls:     map[types.Object][]auditEchoCall{},
		assigned:  map[types.Object][]auditEchoSite{},
		returns:   map[types.Object][]auditEchoSite{},
		seen:      map[ast.Expr]bool{},
		parent:    map[ast.Expr]ast.Expr{},
	}
}

func auditEchoFuncName(d *ast.FuncDecl) string {
	if d.Recv == nil || len(d.Recv.List) == 0 {
		return d.Name.Name
	}
	return "(" + types.ExprString(d.Recv.List[0].Type) + ")." + d.Name.Name
}

// calleeObject resolves the function a call names: a declared function or method, or a local
// variable holding a func literal. nil for anything else.
func (s *auditEchoScanner) calleeObject(call *ast.CallExpr) types.Object {
	var obj types.Object
	switch f := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		obj = s.info.Uses[f]
	case *ast.SelectorExpr:
		obj = s.info.Uses[f.Sel]
	case *ast.IndexExpr: // explicit instantiation f[T](...)
		if id, ok := ast.Unparen(f.X).(*ast.Ident); ok {
			obj = s.info.Uses[id]
		}
	}
	if fn, ok := obj.(*types.Func); ok {
		return fn.Origin()
	}
	if v, ok := obj.(*types.Var); ok && !v.IsField() {
		return v
	}
	return nil
}

// lhsObject is the variable or field an assignment target names.
func (s *auditEchoScanner) lhsObject(e ast.Expr) types.Object {
	switch l := ast.Unparen(e).(type) {
	case *ast.Ident:
		return s.info.ObjectOf(l)
	case *ast.SelectorExpr:
		if v, ok := s.info.Uses[l.Sel].(*types.Var); ok {
			return v
		}
	case *ast.IndexExpr: // m[k] = v, xs[i] = v: the value flows into m / xs
		return s.lhsObject(l.X)
	case *ast.StarExpr:
		return s.lhsObject(l.X)
	}
	return nil
}

func (s *auditEchoScanner) bindParams(owner types.Object, ft *ast.FuncType, fn string) {
	if ft.Params == nil {
		return
	}
	i := 0
	for fi, field := range ft.Params.List {
		_, variadic := field.Type.(*ast.Ellipsis)
		variadic = variadic && fi == len(ft.Params.List)-1
		names := field.Names
		if len(names) == 0 {
			i++
			continue
		}
		for _, n := range names {
			if obj := s.info.Defs[n]; obj != nil {
				s.params[obj] = auditEchoParam{owner: owner, index: i, variadic: variadic, fn: fn}
			}
			i++
		}
	}
}

func auditEchoIsAuditEvent(t types.Type) bool {
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	n, ok := t.(*types.Named)
	return ok && n.Obj().Name() == "AuditEvent"
}

// auditEchoIsBuilder reports whether t is (a pointer to) a type named Builder or Buffer: text
// written into one with WriteString/Write*/fmt.Fprint* comes back out of its String method.
func auditEchoIsBuilder(t types.Type) bool {
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	n, ok := t.(*types.Named)
	return ok && (n.Obj().Name() == "Builder" || n.Obj().Name() == "Buffer")
}

// builderWrite returns the builder variable a call writes text into and the arguments it
// writes: b.WriteString(x) / b.Write*(x), and fmt.Fprint*(&b, ...) / fmt.Fprint*(b, ...).
func (s *auditEchoScanner) builderWrite(call *ast.CallExpr) (types.Object, []ast.Expr) {
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok && strings.HasPrefix(id.Name, "Fprint") && len(call.Args) > 0 {
			return s.builderArg(call.Args[0]), call.Args[1:]
		}
		return nil, nil
	}
	if strings.HasPrefix(sel.Sel.Name, "Fprint") && len(call.Args) > 0 {
		if _, isPkg := s.info.Uses[identOf(sel.X)].(*types.PkgName); isPkg {
			return s.builderArg(call.Args[0]), call.Args[1:]
		}
	}
	if strings.HasPrefix(sel.Sel.Name, "Write") && auditEchoIsBuilder(s.info.TypeOf(sel.X)) {
		return s.lhsObject(sel.X), call.Args
	}
	return nil, nil
}

func identOf(e ast.Expr) *ast.Ident {
	id, _ := ast.Unparen(e).(*ast.Ident)
	return id
}

func (s *auditEchoScanner) builderArg(e ast.Expr) types.Object {
	if u, ok := ast.Unparen(e).(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = u.X
	}
	if !auditEchoIsBuilder(s.info.TypeOf(e)) {
		return nil
	}
	return s.lhsObject(e)
}

// index records parameters, calls, assignments and returns of one file, and returns the base
// sinks it holds: values written to AuditEvent.Description.
func (s *auditEchoScanner) index(f *ast.File) []auditEchoSite {
	var base []auditEchoSite
	for _, decl := range f.Decls {
		d, ok := decl.(*ast.FuncDecl)
		if !ok || d.Body == nil {
			continue
		}
		fn := auditEchoFuncName(d)
		owner := s.info.Defs[d.Name]
		s.bindParams(owner, d.Type, fn)
		owners := []types.Object{owner}
		var stack []ast.Node
		ast.Inspect(d.Body, func(n ast.Node) bool {
			if n == nil {
				if _, ok := stack[len(stack)-1].(*ast.FuncLit); ok {
					owners = owners[:len(owners)-1]
				}
				stack = stack[:len(stack)-1]
				return true
			}
			var parent ast.Node
			if len(stack) > 0 {
				parent = stack[len(stack)-1]
			}
			stack = append(stack, n)
			switch x := n.(type) {
			case *ast.FuncLit:
				var lit types.Object // bound only when the literal is assigned straight to one variable
				if as, ok := parent.(*ast.AssignStmt); ok && len(as.Lhs) == len(as.Rhs) {
					for i, r := range as.Rhs {
						if r == x {
							lit = s.lhsObject(as.Lhs[i])
						}
					}
				}
				if vs, ok := parent.(*ast.ValueSpec); ok && len(vs.Names) == len(vs.Values) {
					for i, r := range vs.Values {
						if r == x {
							lit = s.info.Defs[vs.Names[i]]
						}
					}
				}
				s.bindParams(lit, x.Type, fn)
				owners = append(owners, lit)
			case *ast.CallExpr:
				if obj := s.calleeObject(x); obj != nil {
					s.calls[obj] = append(s.calls[obj], auditEchoCall{call: x, fn: fn})
				}
				if b, args := s.builderWrite(x); b != nil {
					for _, a := range args {
						s.assigned[b] = append(s.assigned[b], auditEchoSite{a, fn})
					}
				}
			case *ast.ReturnStmt:
				if o := owners[len(owners)-1]; o != nil {
					for _, r := range x.Results {
						s.returns[o] = append(s.returns[o], auditEchoSite{r, fn})
					}
				}
			case *ast.AssignStmt:
				for i, l := range x.Lhs {
					r := x.Rhs[0] // a, b := f(): both take the call
					if len(x.Lhs) == len(x.Rhs) {
						r = x.Rhs[i]
					}
					if obj := s.lhsObject(l); obj != nil {
						s.assigned[obj] = append(s.assigned[obj], auditEchoSite{r, fn})
					}
					if sel, ok := ast.Unparen(l).(*ast.SelectorExpr); ok && sel.Sel.Name == "Description" && auditEchoIsAuditEvent(s.info.TypeOf(sel.X)) {
						base = append(base, auditEchoSite{r, fn})
					}
				}
			case *ast.ValueSpec:
				for i, nm := range x.Names {
					if obj := s.info.Defs[nm]; obj != nil && len(x.Values) > 0 {
						r := x.Values[0]
						if len(x.Values) == len(x.Names) {
							r = x.Values[i]
						}
						s.assigned[obj] = append(s.assigned[obj], auditEchoSite{r, fn})
					}
				}
			case *ast.RangeStmt:
				for _, l := range []ast.Expr{x.Key, x.Value} {
					if l == nil {
						continue
					}
					if obj := s.lhsObject(l); obj != nil {
						s.assigned[obj] = append(s.assigned[obj], auditEchoSite{x.X, fn})
					}
				}
			case *ast.CompositeLit:
				base = append(base, s.indexCompositeLit(x, fn)...)
			}
			return true
		})
	}
	return base
}

func (s *auditEchoScanner) indexCompositeLit(x *ast.CompositeLit, fn string) []auditEchoSite {
	t := s.info.TypeOf(x)
	if t == nil {
		return nil
	}
	st, ok := t.Underlying().(*types.Struct)
	if !ok {
		return nil
	}
	isAudit := auditEchoIsAuditEvent(t)
	var base []auditEchoSite
	for i, el := range x.Elts {
		var field *types.Var
		val := el
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			if k, ok := kv.Key.(*ast.Ident); ok {
				field, _ = s.info.Uses[k].(*types.Var)
			}
			val = kv.Value
		} else if i < st.NumFields() {
			field = st.Field(i)
		}
		if field == nil {
			continue
		}
		s.assigned[field] = append(s.assigned[field], auditEchoSite{val, fn})
		if isAudit && field.Name() == "Description" {
			base = append(base, auditEchoSite{val, fn})
		}
	}
	return base
}

// carriesText reports whether a value of type t can hold text worth following.
func auditEchoCarriesText(t types.Type) bool {
	if auditEchoIsBuilder(t) {
		return true
	}
	switch u := t.Underlying().(type) {
	case *types.Basic:
		return u.Info()&types.IsString != 0
	case *types.Interface:
		// any, or a fmt.Stringer-like interface; not context.Context or storage.Storage
		if u.NumMethods() == 0 {
			return true
		}
		for i := range u.NumMethods() {
			if u.Method(i).Name() == "String" {
				return true
			}
		}
		return false
	case *types.Slice:
		return auditEchoCarriesText(u.Elem())
	case *types.Array:
		return auditEchoCarriesText(u.Elem())
	case *types.Map:
		return auditEchoCarriesText(u.Elem())
	case *types.Pointer:
		return auditEchoCarriesText(u.Elem())
	}
	return false
}

func (s *auditEchoScanner) isError(t types.Type) bool {
	if t == nil {
		return false
	}
	if b, ok := t.(*types.Basic); ok && b.Kind() == types.UntypedNil {
		return false
	}
	return types.Implements(t, s.errorType)
}

func (s *auditEchoScanner) relPos(p token.Pos) (string, int) {
	pos := s.fset.Position(p)
	name := pos.Filename
	return filepath.Base(name), pos.Line // internal/core is one flat directory
}

// visit checks one sink value and queues everything it is built from.
func (s *auditEchoScanner) visit(site auditEchoSite, queue *[]auditEchoSite) {
	if s.seen[site.expr] {
		return
	}
	s.seen[site.expr] = true
	var walk func(n ast.Node) bool
	walk = func(n ast.Node) bool {
		e, ok := n.(ast.Expr)
		if !ok {
			return true
		}
		if _, ok := e.(*ast.FuncLit); ok {
			return false
		}
		if tv, ok := s.info.Types[e]; ok && tv.IsType() {
			return false // a conversion's type operand, a composite literal's type
		}
		t := s.info.TypeOf(e)
		if s.isError(t) {
			s.report(site.fn, e)
			return false
		}
		if call, ok := e.(*ast.CallExpr); ok {
			if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok {
				if b, ok := s.info.Uses[id].(*types.Builtin); ok && b.Name() == "recover" {
					s.report(site.fn, e)
					return false
				}
			}
		}
		if t == nil || !auditEchoCarriesText(t) {
			// a bool or number (errors.Is(err, X), len(errs)), a struct, a function name, a
			// package name: nothing below it reaches the text
			return false
		}
		switch x := e.(type) {
		case *ast.Ident:
			s.expandObject(s.info.Uses[x], queue)
		case *ast.SelectorExpr:
			if v, ok := s.info.Uses[x.Sel].(*types.Var); ok && v.IsField() {
				for _, a := range s.assigned[v] {
					*queue = append(*queue, a)
				}
				// a text field of an error value (partial.Leftover, fe.Option) is followed
				// through what is assigned to the field, not reported for its receiver
				return false
			}
		case *ast.CallExpr:
			if obj := s.calleeObject(x); obj != nil {
				for _, r := range s.returns[obj] {
					*queue = append(*queue, r)
				}
			}
			if sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr); ok {
				ast.Inspect(sel.X, walk) // the receiver: err.Error(), ref.String()
			}
			for _, a := range x.Args {
				ast.Inspect(a, walk)
			}
			return false
		}
		return true
	}
	ast.Inspect(site.expr, walk)
}

func (s *auditEchoScanner) expandObject(obj types.Object, queue *[]auditEchoSite) {
	v, ok := obj.(*types.Var)
	if !ok || !auditEchoCarriesText(v.Type()) {
		return
	}
	if p, ok := s.params[v]; ok {
		if p.owner == nil {
			file, _ := s.relPos(v.Pos())
			s.unbound = append(s.unbound, fmt.Sprintf("%s %s (parameter %s of a func literal passed as an argument)", file, p.fn, v.Name()))
			return
		}
		for _, c := range s.calls[p.owner] {
			for i, a := range c.call.Args {
				if i == p.index || (p.variadic && i > p.index) {
					*queue = append(*queue, auditEchoSite{a, c.fn})
				}
			}
		}
		return
	}
	for _, a := range s.assigned[v] {
		*queue = append(*queue, a)
	}
}

func (s *auditEchoScanner) report(fn string, e ast.Expr) {
	file, line := s.relPos(e.Pos())
	var hops []string
	for x := s.current; x != nil && len(hops) < 12; x = s.parent[x] {
		f, l := s.relPos(x.Pos())
		hop := fmt.Sprintf("%s:%d", f, l)
		if slices.Contains(hops, hop) {
			break // a base sink that re-reads the field it writes (event.Description = f(event.Description))
		}
		hops = append(hops, hop)
	}
	s.findings = append(s.findings, auditEchoFinding{
		key:  fmt.Sprintf("%s:%s:%s", file, fn, types.ExprString(e)),
		pos:  fmt.Sprintf("%s:%d", file, line),
		path: strings.Join(hops, " <- "),
	})
}

// scan runs the analysis over files and returns the findings, sorted and de-duplicated by
// position and key.
func (s *auditEchoScanner) scan(files []*ast.File) []auditEchoFinding {
	var queue []auditEchoSite
	for _, f := range files {
		queue = append(queue, s.index(f)...)
	}
	for len(queue) > 0 {
		site := queue[0]
		queue = queue[1:]
		n := len(queue)
		s.current = site.expr
		s.visit(site, &queue)
		for _, q := range queue[n:] {
			if _, ok := s.parent[q.expr]; !ok && q.expr != site.expr {
				s.parent[q.expr] = site.expr
			}
		}
	}
	slices.SortFunc(s.findings, func(a, b auditEchoFinding) int { return strings.Compare(a.pos+a.key, b.pos+b.key) })
	s.findings = slices.CompactFunc(s.findings, func(a, b auditEchoFinding) bool { return a.pos == b.pos && a.key == b.key })
	slices.Sort(s.unbound)
	s.unbound = slices.Compact(s.unbound)
	return s.findings
}

// auditEchoUnbound lists the reviewed sink parameters of func literals passed directly as an
// argument, whose values the scan cannot follow (they come from the callee outside the package).
// Key as the scan prints it, without the line number.
var auditEchoUnbound = map[string]string{
	"secret_render.go (*KeyorixCore).RenderSecretTemplate (parameter ref of a func literal passed as an argument)": "secrettemplate.Render passes the placeholder name parsed from the caller's template; it is the reference being refused, never an error",
}

// TestAuditDescriptions_DoNotFormatErrorText fails on any audit description in internal/core
// built from an error or a recovered panic value, unless the site is in auditEchoAllowed.
// KX_AUDIT_ECHO_REPORT=1 lists every finding, allowed or not.
func TestAuditDescriptions_DoNotFormatErrorText(t *testing.T) {
	fset := token.NewFileSet()
	cfg := &packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedTypes | packages.NeedTypesInfo | packages.NeedSyntax,
		Dir:  ".",
		Fset: fset,
	}
	pkgs, err := packages.Load(cfg, ".")
	if err != nil {
		t.Fatalf("packages.Load: %v", err)
	}
	if packages.PrintErrors(pkgs) > 0 || len(pkgs) != 1 {
		t.Fatalf("audit echo scan: internal/core failed to load or type-check (%d packages)", len(pkgs))
	}
	pkg := pkgs[0]
	if len(pkg.Syntax) < 100 {
		t.Fatalf("audit echo scan: only %d files loaded; the scan would be vacuous", len(pkg.Syntax))
	}
	s := newAuditEchoScanner(fset, pkg.TypesInfo)
	findings := s.scan(pkg.Syntax)
	// The scan must reach the writers it claims to derive; if it stops seeing them, it is blind.
	for _, writer := range []string{"writeAuditEvent", "writeAuditEventFull", "writeAuditEventFailed", "writeAuditEventFailedFull", "writeAuditEventDiff"} {
		obj := pkg.Types.Scope().Lookup("KeyorixCore")
		m, _, _ := types.LookupFieldOrMethod(obj.Type(), true, pkg.Types, writer)
		if m == nil || len(s.calls[m]) == 0 {
			t.Fatalf("audit echo scan: %s not found or never called; the derivation is broken", writer)
		}
		if p := s.descParamIsSink(m.(*types.Func)); !p {
			t.Fatalf("audit echo scan: %s's description parameter was not derived as a sink", writer)
		}
	}

	report := os.Getenv("KX_AUDIT_ECHO_REPORT") != ""
	used := map[string]int{}
	for _, f := range findings {
		if a, ok := auditEchoAllowed[f.key]; ok {
			used[f.key]++
			if report {
				t.Logf("allowed  %s  %s  (%s)", f.pos, f.key, a.why)
			}
			continue
		}
		t.Errorf("%s: audit description formats error or panic text: %s\n\treaches the description via %s\n"+
			"\tKeep the detail in log.Printf and give the audit row fixed wording plus the ids it already names. "+
			"Only an error whose message is a constant written in internal/core may be allowlisted in auditEchoAllowed.", f.pos, f.key, f.path)
	}
	for k, a := range auditEchoAllowed {
		if used[k] != a.n {
			t.Errorf("auditEchoAllowed entry %q expects %d finding(s), the scan found %d; a new use of the same expression needs its own review, a removed one its entry updated", k, a.n, used[k])
		}
	}
	for _, u := range s.unbound {
		if _, ok := auditEchoUnbound[u]; !ok {
			t.Errorf("unreviewed sink the scan cannot follow: %s; review what the callee passes and add it to auditEchoUnbound", u)
		}
	}
	for k := range auditEchoUnbound {
		if !slices.Contains(s.unbound, k) {
			t.Errorf("auditEchoUnbound entry %q matches nothing; remove it", k)
		}
	}
	if report {
		for _, u := range s.unbound {
			t.Logf("unbound  %s", u)
		}
		t.Logf("%d findings, %d allowlist keys used, %d unbound func-literal sink parameters", len(findings), len(used), len(s.unbound))
	}
}

// descParamIsSink reports whether the scan derived fn's parameter named description as a sink:
// i.e. at least one argument passed in that position was visited.
func (s *auditEchoScanner) descParamIsSink(fn *types.Func) bool {
	sig := fn.Type().(*types.Signature)
	for i := range sig.Params().Len() {
		if sig.Params().At(i).Name() != "description" {
			continue
		}
		for _, c := range s.calls[fn] {
			if i < len(c.call.Args) && s.seen[c.call.Args[i]] {
				return true
			}
		}
	}
	return false
}

// TestAuditDescriptions_DoNotFormatErrorText_Calibration runs the scan over a synthetic package
// holding each shape it claims to recognise (red) and each shape it must not flag (green).
func TestAuditDescriptions_DoNotFormatErrorText_Calibration(t *testing.T) {
	const src = `package p

type AuditEvent struct{ Description string; Diff string }
type Core struct{ events []*AuditEvent }
type wrapped struct{ msg string; leftover []string }
func (w *wrapped) Error() string { return w.msg }
type pending struct{ desc string }
type holder struct{ err error }

func Sprintf(format string, args ...any) string { return format }
func Is(err, target error) bool { return err == target }
func classify(err error) string { return "class" }

func (c *Core) write(description string) { c.events = append(c.events, &AuditEvent{Description: description}) }
func (c *Core) writePositional(d string) { c.events = append(c.events, &AuditEvent{d, ""}) }
func (c *Core) assignField(d string) { ev := &AuditEvent{}; ev.Description = d; c.events = append(c.events, ev) }
func (c *Core) wrapper(id uint, desc string) { c.write(Sprintf("item %d: %s", id, desc)) }
func reason(err error) string { return "failed: " + err.Error() }
type Builder struct{} // stands in for strings.Builder: bodies outside the package are not read
func (b *Builder) WriteString(x string) {}
func (b *Builder) String() string { return "" }
func Fprintf(b *Builder, format string, args ...any) {}

// red
func directVerb(c *Core, err error) { c.write(Sprintf("x: %v", err)) }
func errorMethod(c *Core, err error) { c.write("x: " + err.Error()) }
func throughLocal(c *Core, err error) { d := Sprintf("x: %v", err); c.write(d) }
func throughPlusAssign(c *Core, err error) { d := "x"; d += err.Error(); c.write(d) }
func throughWrapper(c *Core, err error) { c.wrapper(1, err.Error()) }
func throughPositional(c *Core, err error) { c.writePositional(Sprintf("%v", err)) }
func throughFieldAssign(c *Core, err error) { c.assignField(Sprintf("%v", err)) }
func throughStructField(c *Core, err error) { p := pending{desc: Sprintf("%v", err)}; c.write(p.desc) }
func throughReturn(c *Core, err error) { c.write(reason(err)) }
func concreteError(c *Core, w *wrapped) { c.write(Sprintf("%v", w)) }
func errorField(c *Core, h *holder) { c.write(Sprintf("%v", h.err)) }
func panicValue(c *Core) { defer func() { if r := recover(); r != nil { c.write(Sprintf("panicked: %v", r)) } }() }
func throughClosure(c *Core, err error) { fail := func(d string) { c.write(d) }; fail(err.Error()) }
func classifier(c *Core, err error) { c.write(classify(err)) }
func throughBuilder(c *Core, err error) { var b Builder; b.WriteString(err.Error()); c.write(b.String()) }
func throughFprintf(c *Core, err error) { var b Builder; Fprintf(&b, "x: %v", err); c.write(b.String()) }
func throughMapIndex(c *Core, err error) { m := map[string]string{}; m["k"] = err.Error(); c.write(m["k"]) }

// green
func textFieldOfError(c *Core, w *wrapped) { c.write(Sprintf("leftover %v", w.leftover)) }
func idsOnly(c *Core, id uint, name string) { c.write(Sprintf("item %d (%s) removed", id, name)) }
func boolOfError(c *Core, err, target error) { c.write(Sprintf("matched=%t", Is(err, target))) }
func notADescription(c *Core, err error) { c.events = append(c.events, &AuditEvent{Description: "fixed", Diff: err.Error()}) }
func errorNotInAudit(c *Core, err error) string { c.write("fixed"); return err.Error() }
func builderNotInAudit(c *Core, err error) string { var b Builder; b.WriteString(err.Error()); c.write("fixed"); return b.String() }
`
	want := []string{
		"src.go:classifier:err",
		"src.go:concreteError:w",
		"src.go:directVerb:err",
		"src.go:errorField:h.err",
		"src.go:errorMethod:err",
		"src.go:panicValue:recover()",
		"src.go:reason:err",
		"src.go:throughBuilder:err",
		"src.go:throughClosure:err",
		"src.go:throughFieldAssign:err",
		"src.go:throughFprintf:err",
		"src.go:throughLocal:err",
		"src.go:throughMapIndex:err",
		"src.go:throughPlusAssign:err",
		"src.go:throughPositional:err",
		"src.go:throughReturn:err",
		"src.go:throughStructField:err",
		"src.go:throughWrapper:err",
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "src.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
	if _, err := (&types.Config{}).Check("p", fset, []*ast.File{f}, info); err != nil {
		t.Fatalf("synthetic source does not type-check: %v", err)
	}
	s := newAuditEchoScanner(fset, info)
	var got []string
	for _, fd := range s.scan([]*ast.File{f}) {
		got = append(got, fd.key)
	}
	slices.Sort(got)
	got = slices.Compact(got)
	if !slices.Equal(got, want) {
		t.Fatalf("calibration mismatch\n got: %q\nwant: %q", got, want)
	}
}
