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

	"github.com/keyorixhq/keyorix/internal/guardrules"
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
	"auth.go:(*KeyorixCore).ResolveSessionAuthFacts:err": {1,
		"argument of the classifier sessionFactsCause (#5126), which returns one of four constants"},
	"rotation_executor.go:(*KeyorixCore).rotateOneSecret:rerr": {1,
		"the branch guarded by errors.Is(rerr, ErrRotatedValueStoredSecretDeleted): RotateSecret returns errRotatedValueStoredSecretDeleted unwrapped, whose text is an i18n constant plus the secret id and version number; every other rerr use in the function goes to the log"},
	"audit_seal.go:(*KeyorixCore).readAuditSeals:perr": {1,
		"parseAuditSeals returns only errAuditSealMalformed, bare or wrapped with a record sequence number"},
	"audit_checkpoint.go:(*KeyorixCore).WriteAuditCheckpoint:err": {1,
		"guarded by errors.Is(err, errAuditSignedStateTruncation), made only by refuseAuditStateTruncation: ErrAuditCheckpointRefused + errAuditSignedStateTruncation + a reason auditVerifyStateTruncation formats from constants and counts/ids"},
	"audit_verify_incremental.go:(*KeyorixCore).writeIncrementalCheckpointLocked:rerr": {1,
		"refuseAuditStateTruncation(reason): constants plus the auditVerifyStateTruncation reason (constants and counts/ids)"},
	"audit_verify_incremental.go:(*KeyorixCore).writeIncrementalCheckpointLocked:err": {1,
		"guarded by errors.Is(err, ErrAuditCheckpointRefused): every such error in core wraps constants, ids, counts, a chain-walk verdict (constants from internal/storage) or ErrAuditSealsUntrusted (signCheckpointUnder); none wraps a storage or driver error, and none quotes a stored key_version (a row value, attacker-writable in exactly the tamper case)"},
	// Found when the scan learned to follow one result of a multi-value call (reason, err := f()):
	"audit_key_transition.go:(*KeyorixCore).auditKeyTransitionProblem:perr": {1,
		"parseAuditKeyTransitions returns only errAuditKeyTransitionMalformed, bare or wrapped with a record sequence number (an int)"},
	"audit_key_transition.go:(*KeyorixCore).writeCarriedCheckpoint:err": {1,
		"guarded by errors.Is(err, ErrAuditCheckpointRefused), from writeAuditCheckpointLocked: same sources as the writeIncrementalCheckpointLocked:err entry (constants, ids, counts, a chain-walk verdict, ErrAuditSealsUntrusted; no storage or driver error, no stored key_version)"},
	"compliance_posture.go:(*CompliancePosture).degrade:err": {1,
		"DegradedReasons entries are \"<area>: <err>\"; the one description path to them is degradedAreas (the evidence export's DEGRADED note), which keeps only the text before the first \": \", the area: constants and ids written by every degrade caller, none containing \": \". Caveat: the key is the source, so a second description path to DegradedReasons would be hidden by this entry"},
	// Text fields of an error value that core never assigns (filled outside the package):
	"dynamic_secrets.go:(*KeyorixCore).revokeLoadedLease:fe.Option": {2,
		"two uses, the lease's RevokeError column and the audit row's refused option. dsn.ForbiddenOptionError.Option is an option NAME: a fixed name (tlsInsecure, skip_verify, allowallfiles), a key matched against a fixed list, or the key a regex extracts from the admin DSN (internal/core/dsn, internal/dynamic); never the option's value (a password, host) or any other part of the DSN"},
	// Persisted error column (RotationPolicy.LastRotationError, via stampRotationState):
	"rotation_executor.go:(*KeyorixCore).rotateOneSecret:ErrSecretMutationAuditUnavailable": {1,
		"the sentinel itself: fmt.Errorf(\"%w\", ErrMutationAuditUnavailable), whose text is the constant MutationAuditUnavailableMessage in mutation_audit_tx.go; stamped as the failure detail when the started row is refused"},
	"rotation_executor.go:(*KeyorixCore).rotateOneSecret:partial.Leftover": {1,
		"ports.RotationPartialError.Leftover: the internal/rotation backends fill it with the ids of the prior keys (AWS access key id, Azure key id, GCP key resource name) they failed to remove, never key material or upstream error text"},
	"rotation_executor.go:(*KeyorixCore).RotateSecretOnDemand:partial.Leftover": {1,
		"ports.RotationPartialError.Leftover: the internal/rotation backends fill it with the ids of the prior keys (AWS access key id, Azure key id, GCP key resource name) they failed to remove, never key material or upstream error text"},
}

// Persisted error columns are base sinks too (ERRTEXT-ROWS-TAILS-1): a text column an admin
// reads in the UI or API gets the same rule as an audit description, because it is the same
// leak read through another door. A value is a base sink when it is
//   - written to a struct field named in auditEchoPersistedFields (a keyed or positional
//     composite literal, or an assignment): DynamicSecretLease.RevokeError and
//     RotationPolicy.LastRotationError, wherever core fills them;
//   - passed as argument n of a call to a method named in auditEchoPersistedCalls: the storage
//     methods that write those columns (UpdateRotationState's errMsg, RecordDynamicSecretLease
//     Revocation's revokeError). They are interface methods, which the scan cannot resolve to a
//     declaration, so the argument is named here instead of derived.
//
// A new text column that holds an error message is added to these two tables in the PR that
// adds the column; the guard cannot find one by itself.
var (
	auditEchoPersistedFields = map[string]bool{"RevokeError": true, "LastRotationError": true}
	auditEchoPersistedCalls  = map[string]int{"UpdateRotationState": 3, "RecordDynamicSecretLeaseRevocation": 4}
)

// auditEchoFinding is one place where error or panic text reaches an audit description or a
// persisted error column.
type auditEchoFinding struct {
	key  string // "<file>:<function>:<source expression>", the allowlist key
	pos  string // "<file>:<line>", for the failure message
	path string // the sink values it was reached through, nearest first, ending at the Description write
}

type auditEchoSite struct {
	expr ast.Expr
	fn   string // enclosing top-level function, "(*T).M" or "f"
	// result selects one value of a multi-value expr: n > 0 is its n-th result (a, b := f()
	// records f() with result 1 for a and 2 for b). In returns, n > 0 is the result
	// position the returned expression fills (return x, err); 0 is the whole value.
	result int
}

// auditEchoSeenKey is one visited sink value: an expression, or one result of it.
type auditEchoSeenKey struct {
	expr   ast.Expr
	result int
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
//   - a call to a function declared in the package makes its return values a sink; for a
//     multi-value call (d, err := f(), area, _, _ := strings.Cut(r, ": ")) only the result the
//     sink holds: f's returned values in that position, and the call's arguments.
//
// Only sub-expressions whose type can carry text are expanded: string, interfaces, and
// slices/arrays/maps/pointers of those. A bool or integer sub-expression (errors.Is(err, X),
// len(errs)) is not entered, and neither is a func literal's body.
//
// A sink value is a finding when it contains a sub-expression whose type implements error
// (err, wrapped errors, err.Error() via its receiver, a struct field of type error), a slice,
// array, map or pointer whose element is an error ([]error, map[K]error formatted with %v), a
// call to the builtin recover (reached through the variable it was stored in), or a text field
// read from an error value that no code in the package assigns (url.Error.Op, pgconn's
// PgError.Detail, ports.RotationPartialError.Leftover): its text comes from outside core.
// A text field of an error value that core does assign is followed through those assignments.
//
// What it silently skips — each is a hole, not a judgement that the shape is safe:
//   - text that passes through a []byte or []rune: string([]byte(err.Error())),
//     []byte(err.Error()) written with b.Write, buf.Bytes(); byte and rune slices are not
//     followed (carriesText is false for them);
//   - a text field of an error value that core assigns somewhere is followed only through
//     core's own assignments: a value the same field gets outside the package is not seen;
//   - a text field of a value that is not an error (a model row read back from storage) is
//     followed only through core's assignments to it; the error columns known today
//     (RevokeError, LastRotationError) are base sinks (auditEchoPersistedFields/Calls), a new
//     one is not found by itself and must be added to those tables with the column;
//   - calls it cannot resolve to a declaration in this package: calls through an interface
//     method, a func-typed struct field or parameter, or a method value; and a parameter of a
//     func literal that is passed directly as an argument (its caller is outside the scan).
//     The last kind is listed (s.unbound) and each one must be reviewed in auditEchoUnbound;
//   - flow through a call to a function outside the package other than by its arguments and
//     receiver (a value stashed in a library object and read back later);
//   - a multi-value call passed straight as the arguments of another call, f(g()): g's
//     returned values are not followed (its arguments are);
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

	seen     map[auditEchoSeenKey]bool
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
		seen:      map[auditEchoSeenKey]bool{},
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
				if sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr); ok {
					if i, ok := auditEchoPersistedCalls[sel.Sel.Name]; ok && i < len(x.Args) {
						base = append(base, auditEchoSite{expr: x.Args[i], fn: fn})
					}
				}
				if b, args := s.builderWrite(x); b != nil {
					for _, a := range args {
						s.assigned[b] = append(s.assigned[b], auditEchoSite{expr: a, fn: fn})
					}
				}
			case *ast.ReturnStmt:
				if o := owners[len(owners)-1]; o != nil {
					for i, r := range x.Results {
						pos := 0 // return g(): the whole (possibly multi-value) result
						if len(x.Results) > 1 {
							pos = i + 1
						}
						s.returns[o] = append(s.returns[o], auditEchoSite{expr: r, fn: fn, result: pos})
					}
				}
			case *ast.AssignStmt:
				for i, l := range x.Lhs {
					site := auditEchoSite{expr: x.Rhs[0], fn: fn, result: i + 1} // a, b := f(): a takes result 1
					if len(x.Lhs) == len(x.Rhs) {
						site = auditEchoSite{expr: x.Rhs[i], fn: fn}
					}
					if obj := s.lhsObject(l); obj != nil {
						s.assigned[obj] = append(s.assigned[obj], site)
					}
					if sel, ok := ast.Unparen(l).(*ast.SelectorExpr); ok &&
						(sel.Sel.Name == "Description" && auditEchoIsAuditEvent(s.info.TypeOf(sel.X)) || auditEchoPersistedFields[sel.Sel.Name]) {
						base = append(base, site)
					}
				}
			case *ast.ValueSpec:
				for i, nm := range x.Names {
					if obj := s.info.Defs[nm]; obj != nil && len(x.Values) > 0 {
						site := auditEchoSite{expr: x.Values[0], fn: fn, result: i + 1}
						if len(x.Values) == len(x.Names) {
							site = auditEchoSite{expr: x.Values[i], fn: fn}
						}
						s.assigned[obj] = append(s.assigned[obj], site)
					}
				}
			case *ast.RangeStmt:
				for _, l := range []ast.Expr{x.Key, x.Value} {
					if l == nil {
						continue
					}
					if obj := s.lhsObject(l); obj != nil {
						s.assigned[obj] = append(s.assigned[obj], auditEchoSite{expr: x.X, fn: fn})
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
		s.assigned[field] = append(s.assigned[field], auditEchoSite{expr: val, fn: fn})
		if isAudit && field.Name() == "Description" || auditEchoPersistedFields[field.Name()] {
			base = append(base, auditEchoSite{expr: val, fn: fn})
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
		for m := range u.Methods() {
			if m.Name() == "String" {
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
	case *types.Tuple: // a multi-value call: area, _, _ := strings.Cut(r, ": ")
		for v := range u.Variables() {
			if auditEchoCarriesText(v.Type()) {
				return true
			}
		}
		return false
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

// isErrorValue reports whether t, or a pointer to it, implements error: the receiver of a
// field read like fe.Option (*ForbiddenOptionError) or pgErr.Detail.
func (s *auditEchoScanner) isErrorValue(t types.Type) bool {
	if t == nil {
		return false
	}
	return s.isError(t) || (!types.IsInterface(t) && s.isError(types.NewPointer(t)))
}

// holdsErrors reports whether t is a slice, array, map (by its values) or pointer whose
// element is, at any depth, an error: []error and map[string]error print each error's text
// under %v. Nesting deeper than 8 levels (only a self-referential type gets there) is not
// followed.
func (s *auditEchoScanner) holdsErrors(t types.Type) bool { return s.holdsErrorsAt(t, 0) }

func (s *auditEchoScanner) holdsErrorsAt(t types.Type, depth int) bool {
	if t == nil || depth > 8 {
		return false
	}
	var elem types.Type
	switch u := t.Underlying().(type) {
	case *types.Slice:
		elem = u.Elem()
	case *types.Array:
		elem = u.Elem()
	case *types.Map:
		elem = u.Elem()
	case *types.Pointer:
		elem = u.Elem()
	default:
		return false
	}
	return s.isError(elem) || s.holdsErrorsAt(elem, depth+1)
}

func (s *auditEchoScanner) relPos(p token.Pos) (string, int) {
	pos := s.fset.Position(p)
	name := pos.Filename
	return filepath.Base(name), pos.Line // internal/core is one flat directory
}

// visit checks one sink value and queues everything it is built from.
func (s *auditEchoScanner) visit(site auditEchoSite, queue *[]auditEchoSite) {
	if s.seen[auditEchoSeenKey{site.expr, site.result}] {
		return
	}
	s.seen[auditEchoSeenKey{site.expr, site.result}] = true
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
		want := 0 // which result of a multi-value root expression the sink holds
		if tup, ok := t.(*types.Tuple); ok && e == site.expr && site.result > 0 && site.result <= tup.Len() {
			want = site.result
			t = tup.At(want - 1).Type()
		}
		if s.isError(t) || s.holdsErrors(t) {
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
				if len(s.assigned[v]) == 0 && s.isErrorValue(s.info.TypeOf(x.X)) {
					// a text field of an error value that nothing in the package fills
					// (pgErr.Detail, urlErr.URL, partial.Leftover): its text comes from
					// outside core, so it is reported, not silently followed into nothing
					s.report(site.fn, e)
					return false
				}
				*queue = append(*queue, s.assigned[v]...)
				// a text field of an error value that core fills is followed through what
				// is assigned to the field, not reported for its receiver
				return false
			}
		case *ast.CallExpr:
			if obj := s.calleeObject(x); obj != nil {
				_, multi := t.(*types.Tuple) // still a tuple: no result was selected
				for _, r := range s.returns[obj] {
					switch {
					case multi:
						// f(g()) with g multi-valued: which result goes where is not
						// tracked; g's returns are not followed (a stated hole)
					case want == 0 || r.result == want:
						*queue = append(*queue, auditEchoSite{expr: r.expr, fn: r.fn})
					case r.result == 0: // return h(): the same result of h
						*queue = append(*queue, auditEchoSite{expr: r.expr, fn: r.fn, result: want})
					}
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
					*queue = append(*queue, auditEchoSite{expr: a, fn: c.fn})
				}
			}
		}
		return
	}
	*queue = append(*queue, s.assigned[v]...)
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
// KX_AUDIT_ECHO_REPORT=1 lists every finding, allowed or not. It walks every file of the package,
// so it reports through guardrules.Rollout (docs/guard-rollout-contract.md rule 2).
func TestAuditDescriptions_DoNotFormatErrorText(t *testing.T) {
	g := guardrules.Rollout(t)
	fset := token.NewFileSet()
	auditEchoScanOtherPackages(t)
	cfg := &packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedTypes | packages.NeedTypesInfo | packages.NeedSyntax,
		Dir:  ".",
		Fset: fset,
	}
	pkgs, err := packages.Load(cfg, ".")
	if err != nil {
		g.Fatalf("packages.Load: %v", err)
	}
	if packages.PrintErrors(pkgs) > 0 || len(pkgs) != 1 {
		g.Fatalf("audit echo scan: internal/core failed to load or type-check (%d packages)", len(pkgs))
	}
	pkg := pkgs[0]
	if len(pkg.Syntax) < 100 {
		g.Fatalf("audit echo scan: only %d files loaded; the scan would be vacuous", len(pkg.Syntax))
	}
	s := newAuditEchoScanner(fset, pkg.TypesInfo)
	findings := s.scan(pkg.Syntax)
	// The scan must reach the writers it claims to derive; if it stops seeing them, it is blind.
	for _, writer := range []string{"writeAuditEvent", "writeAuditEventFull", "writeAuditEventFailed", "writeAuditEventFailedFull", "writeAuditEventDiff"} {
		obj := pkg.Types.Scope().Lookup("KeyorixCore")
		m, _, _ := types.LookupFieldOrMethod(obj.Type(), true, pkg.Types, writer)
		if m == nil || len(s.calls[m]) == 0 {
			g.Fatalf("audit echo scan: %s not found or never called; the derivation is broken", writer)
		}
		if p := s.descParamIsSink(m.(*types.Func)); !p {
			g.Fatalf("audit echo scan: %s's description parameter was not derived as a sink", writer)
		}
	}

	report := os.Getenv("KX_AUDIT_ECHO_REPORT") != ""
	used := map[string]int{}
	for _, f := range findings {
		if a, ok := auditEchoAllowed[f.key]; ok {
			used[f.key]++
			if report {
				g.Logf("allowed  %s  %s  (%s)", f.pos, f.key, a.why)
			}
			continue
		}
		g.Errorf("%s: audit description or persisted error column formats error or panic text: %s\n\treaches the description or column via %s\n"+
			"\tKeep the detail in log.Printf and give the audit row fixed wording plus the ids it already names. "+
			"Only an error whose message is a constant written in internal/core may be allowlisted in auditEchoAllowed.", f.pos, f.key, f.path)
	}
	for k, a := range auditEchoAllowed {
		if used[k] != a.n {
			g.Errorf("auditEchoAllowed entry %q expects %d finding(s), the scan found %d; a new use of the same expression needs its own review, a removed one its entry updated", k, a.n, used[k])
		}
	}
	for _, u := range s.unbound {
		if _, ok := auditEchoUnbound[u]; !ok {
			g.Errorf("unreviewed sink the scan cannot follow: %s; review what the callee passes and add it to auditEchoUnbound", u)
		}
	}
	for k := range auditEchoUnbound {
		if !slices.Contains(s.unbound, k) {
			g.Errorf("auditEchoUnbound entry %q matches nothing; remove it", k)
		}
	}
	if report {
		for _, u := range s.unbound {
			g.Logf("unbound  %s", u)
		}
		g.Logf("%d findings, %d allowlist keys used, %d unbound func-literal sink parameters", len(findings), len(used), len(s.unbound))
	}
}

// auditEchoOtherPackages are packages outside internal/core that build models.AuditEvent
// themselves (host-side commands that work below core). The same sinks and rules apply; the
// scan is package-local, so it follows values inside the package only. server/http,
// server/grpc and cli are NOT scanned: they write audit rows through core.
var auditEchoOtherPackages = []string{"github.com/keyorixhq/keyorix/server/admin"}

// auditEchoOtherAllowed lists reviewed uses in those packages, keyed "<package base>/<file>:<function>:<expression>",
// with the finding count and the reason, as auditEchoAllowed does.
var auditEchoOtherAllowed = map[string]struct {
	n   int
	why string
}{}

// auditEchoOtherUnbound lists the reviewed sink parameters of func literals passed directly as an
// argument in those packages, keyed "<package base>/<key as the scan prints it>".
var auditEchoOtherUnbound = map[string]string{
	"admin/init_certificates.go askACMEChoice (parameter a of a func literal passed as an argument)":  "askValid passes the operator's own typed answer at the host console of `admin init`; choiceFromFlags validates it as a name, and it is never an error",
	"admin/init_certificates.go askLANChoice (parameter a of a func literal passed as an argument)":   "askValid passes the operator's own typed answer at the host console of `admin init`; choiceFromFlags validates it as names, and it is never an error",
	"admin/init_certificates.go askProxyChoice (parameter a of a func literal passed as an argument)": "askValid passes the operator's own typed answer at the host console of `admin init`; choiceFromFlags validates it as proxy addresses, and it is never an error",
	"admin/tls_names.go init (parameter args of a func literal passed as an argument)":                "cobra passes the names the operator typed on the command line of `admin tls names add|remove`; localca.ParseNames validates each, and it is never an error",
}

// auditEchoScanOtherPackages applies the scan to auditEchoOtherPackages, one subtest per
// package of TestAuditDescriptions_DoNotFormatErrorText, so it reports through the same
// docs/guard-rollout.d row (looked up by the part of the test name before the first "/").
func auditEchoScanOtherPackages(t *testing.T) {
	for _, pattern := range auditEchoOtherPackages {
		base := pattern[strings.LastIndex(pattern, "/")+1:]
		t.Run(base, func(t *testing.T) {
			g := guardrules.Rollout(t)
			fset := token.NewFileSet()
			pkgs, err := packages.Load(&packages.Config{
				Mode: packages.NeedName | packages.NeedFiles | packages.NeedTypes | packages.NeedTypesInfo | packages.NeedSyntax,
				Dir:  ".",
				Fset: fset,
			}, pattern)
			if err != nil {
				g.Fatalf("packages.Load %s: %v", pattern, err)
			}
			if packages.PrintErrors(pkgs) > 0 || len(pkgs) != 1 {
				g.Fatalf("audit echo scan: %s failed to load or type-check (%d packages)", pattern, len(pkgs))
			}
			s := newAuditEchoScanner(fset, pkgs[0].TypesInfo)
			findings := s.scan(pkgs[0].Syntax)
			if len(s.seen) == 0 {
				g.Fatalf("audit echo scan: %s: no audit description sink was reached; the scan is blind (or the package no longer writes audit rows)", pattern)
			}
			used := map[string]int{}
			for _, f := range findings {
				key := base + "/" + f.key
				if _, ok := auditEchoOtherAllowed[key]; ok {
					used[key]++
					continue
				}
				g.Errorf("%s/%s: audit description or persisted error column formats error or panic text: %s\n\treaches it via %s\n"+
					"\tKeep the detail in the operator's console or log and give the audit row fixed wording. "+
					"Only an error whose message is a constant may be allowlisted in auditEchoOtherAllowed.", base, f.pos, key, f.path)
			}
			for k, a := range auditEchoOtherAllowed {
				if strings.HasPrefix(k, base+"/") && used[k] != a.n {
					g.Errorf("auditEchoOtherAllowed entry %q expects %d finding(s), the scan found %d", k, a.n, used[k])
				}
			}
			for _, u := range s.unbound {
				if _, ok := auditEchoOtherUnbound[base+"/"+u]; !ok {
					g.Errorf("unreviewed sink the scan cannot follow in %s: %s; review what the callee passes and add it to auditEchoOtherUnbound", base, u)
				}
			}
			for k := range auditEchoOtherUnbound {
				if strings.HasPrefix(k, base+"/") && !slices.Contains(s.unbound, strings.TrimPrefix(k, base+"/")) {
					g.Errorf("auditEchoOtherUnbound entry %q matches nothing; remove it", k)
				}
			}
			if os.Getenv("KX_AUDIT_ECHO_REPORT") != "" {
				g.Logf("%s: %d findings, %d sink values reached", base, len(findings), len(s.seen))
			}
		})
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
			if i < len(c.call.Args) && s.seen[auditEchoSeenKey{c.call.Args[i], 0}] {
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
type Lease struct{ RevokeError string; Status string }
type Policy struct{ LastRotationError string }
type Store struct{}
func (Store) UpdateRotationState(ctx int, id uint, state, errMsg string) error { return nil }
func (Store) RecordDynamicSecretLeaseRevocation(ctx int, id, status, reason, revokeError string) (bool, error) { return true, nil }
type Core struct{ events []*AuditEvent }
type wrapped struct{ msg string; leftover []string }
func (w *wrapped) Error() string { return w.msg }
type pending struct{ desc string }
type holder struct{ err error }
type extErr struct{ Detail string } // Detail is filled outside the package (pgconn.PgError.Detail)
func (e *extErr) Error() string { return "ext" }
func newWrapped() *wrapped { return &wrapped{msg: "rotate failed", leftover: []string{"key-1"}} }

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
func errorSlice(c *Core, errs []error) { c.write(Sprintf("failures: %v", errs)) }
func errorMap(c *Core, m map[string]error) { c.write(Sprintf("failures: %v", m)) }
func externalFieldOfError(c *Core, e *extErr) { c.write(Sprintf("refused: %s", e.Detail)) } // allowlisted by key when its source is reviewed
func describe(err error) (string, bool) { return "x: " + err.Error(), true }
func Cut(s, sep string) (string, string, bool) { return s, "", false } // stands in for strings.Cut
func throughMultiValue(c *Core, err error) { d, _ := describe(err); c.write(d) }
func throughMultiValueArg(c *Core, err error) { area, _, _ := Cut(err.Error(), ": "); c.write(area) }
func pair(id uint) (string, error) { var err error = &wrapped{msg: "m"}; return "fixed", err }
func forward(id uint) (string, error) { return pair(id) }

// red: persisted error columns (auditEchoPersistedFields / auditEchoPersistedCalls)
func columnLiteral(err error) *Lease { return &Lease{RevokeError: "orphaned: " + err.Error()} }
func columnPositional(err error) *Lease { return &Lease{err.Error(), "x"} }
func columnAssign(l *Lease, err error) { l.RevokeError = Sprintf("refused: %v", err) }
func columnOtherField(p *Policy, err error) { p.LastRotationError = err.Error() }
func columnThroughLocal(l *Lease, err error) { msg := "x: " + err.Error(); l.RevokeError = msg }
func columnStoreCall(s Store, err error) { _ = s.UpdateRotationState(0, 1, "failed", err.Error()) }
func columnStoreCallParam(s Store, state, errMsg string) { _ = s.UpdateRotationState(0, 1, state, errMsg) }
func columnStoreCallThroughParam(s Store, err error) { columnStoreCallParam(s, "failed", err.Error()) }
func columnRecordCall(s Store, err error) { _, _ = s.RecordDynamicSecretLeaseRevocation(0, "l", "revoke_failed", "manual", err.Error()) }
func columnPanicValue(l *Lease) { defer func() { if r := recover(); r != nil { l.RevokeError = Sprintf("%v", r) } }() }

// green
func textFieldOfError(c *Core, w *wrapped) { c.write(Sprintf("leftover %v", w.leftover)) } // filled in newWrapped
func countOfErrors(c *Core, errs []error, m map[string]error) { c.write(Sprintf("%d+%d failures", len(errs), len(m))) }
func otherResultIsError(c *Core, id uint) { d, _ := pair(id); c.write(d) } // only result 1 is followed
func otherResultThroughReturn(c *Core, id uint) { d, _ := forward(id); c.write(d) }
func idsOnly(c *Core, id uint, name string) { c.write(Sprintf("item %d (%s) removed", id, name)) }
func classifyBool(b bool) string { if b { return "yes" }; return "no" }
func columnFixed(l *Lease, id uint) { l.RevokeError = Sprintf("orphaned on aborted issue %d", id) }
func columnBoolOfError(l *Lease, err, target error) { l.RevokeError = Sprintf("matched=%t", Is(err, target)) }
func columnClassifierOfBool(p *Policy, err, target error) { p.LastRotationError = classifyBool(Is(err, target)) }
func columnStoreFixed(s Store) { _ = s.UpdateRotationState(0, 1, "failed", "fixed") }
func columnErrorOnlyLogged(l *Lease, err error) string { l.RevokeError = "fixed"; return err.Error() }
func columnOtherFieldOfLease(l *Lease, err error) { l.Status = err.Error() } // only the named columns are sinks
func boolOfError(c *Core, err, target error) { c.write(Sprintf("matched=%t", Is(err, target))) }
func notADescription(c *Core, err error) { c.events = append(c.events, &AuditEvent{Description: "fixed", Diff: err.Error()}) }
func errorNotInAudit(c *Core, err error) string { c.write("fixed"); return err.Error() }
func builderNotInAudit(c *Core, err error) string { var b Builder; b.WriteString(err.Error()); c.write("fixed"); return b.String() }
`
	want := []string{
		"src.go:classifier:err",
		"src.go:columnAssign:err",
		"src.go:columnLiteral:err",
		"src.go:columnOtherField:err",
		"src.go:columnPanicValue:recover()",
		"src.go:columnPositional:err",
		"src.go:columnRecordCall:err",
		"src.go:columnStoreCall:err",
		"src.go:columnStoreCallThroughParam:err",
		"src.go:columnThroughLocal:err",
		"src.go:concreteError:w",
		"src.go:describe:err",
		"src.go:directVerb:err",
		"src.go:errorField:h.err",
		"src.go:errorMap:m",
		"src.go:errorMethod:err",
		"src.go:errorSlice:errs",
		"src.go:externalFieldOfError:e.Detail",
		"src.go:panicValue:recover()",
		"src.go:reason:err",
		"src.go:throughBuilder:err",
		"src.go:throughClosure:err",
		"src.go:throughFieldAssign:err",
		"src.go:throughFprintf:err",
		"src.go:throughLocal:err",
		"src.go:throughMapIndex:err",
		"src.go:throughMultiValue:err",
		"src.go:throughMultiValueArg:err",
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
