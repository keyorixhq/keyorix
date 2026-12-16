package guards

// atomicity_free_functions_test.go — the escape and audit-before-write scans for FREE
// functions (GUARD-ATOMICITY-BLINDSPOTS-2 item 3, #5334).
//
// server/admin is mostly free functions that take a storage.Storage
// (`performRecoverAdmin(ctx, store, ...)`). The write-count scan has walked them since
// #5533 (atomicityStorageParam), but the escape and audit-before-write scans read
// methods only, so in those functions
//
//   - a call on the outer handle inside its own WithTransaction closure
//     (`store.WithTransaction(ctx, func(tx) { store.CreateX(...) })`) was never reported;
//   - a success audit event written through the handle (`store.LogAuditEvent`, how
//     server/admin writes them) before a later write was never reported.
//
// Both are walked only in the widened roots (atomicityInWidenedRoot) and only through
// the function's first storage.Storage parameter, so every hit is "widened": reported
// through guardrules.Rollout, report-only until a green nightly on main.
//
// What this does not see: a handle copied to a local before the call; a handle reached
// through a struct parameter; a closure that redeclares the parameter's name (it is the
// transaction handle then, so nothing escapes); an audit event whose Success field is not
// a literal is treated as a success claim, and one with `Success: false` as a failure
// event (exempt by construction, like the *Denied / *Failed writers of the method scan);
// control flow, as everywhere in this guard.

import (
	"go/ast"
	"go/token"
	"strings"
)

// freeFunctionHandle returns the storage parameter of a free function in a widened root,
// or "" when fd is a method, is outside the widened roots, or takes no storage handle.
func freeFunctionHandle(path string, fd *ast.FuncDecl) string {
	if fd.Recv != nil || fd.Body == nil || !atomicityInWidenedRoot(path) {
		return ""
	}
	return atomicityStorageParam(fd)
}

// funcLitDeclares reports whether fl has a parameter named name.
func funcLitDeclares(fl *ast.FuncLit, name string) bool {
	for _, field := range fl.Type.Params.List {
		for _, n := range field.Names {
			if n.Name == name {
				return true
			}
		}
	}
	return false
}

// freeFunctionEscapes returns the calls made on handle inside a closure that is passed to
// handle.WithTransaction (the closure got its own tx and must use it).
func freeFunctionEscapes(fset *token.FileSet, fd *ast.FuncDecl, handle, file string, key string) []escapeHit {
	var hits []escapeHit
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "WithTransaction" {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); !ok || id.Name != handle {
			return true
		}
		for _, a := range call.Args {
			fl, ok := a.(*ast.FuncLit)
			if !ok || funcLitDeclares(fl, handle) {
				continue
			}
			ast.Inspect(fl.Body, func(m ast.Node) bool {
				if inner, ok := m.(*ast.FuncLit); ok && funcLitDeclares(inner, handle) {
					return false
				}
				c2, ok := m.(*ast.CallExpr)
				if !ok {
					return true
				}
				s2, ok := c2.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if id, ok := s2.X.(*ast.Ident); ok && id.Name == handle {
					hits = append(hits, escapeHit{
						file: file, fn: key, line: fset.Position(c2.Pos()).Line,
						call: handle + "." + s2.Sel.Name, widened: true,
					})
				}
				return true
			})
		}
		return true
	})
	return hits
}

// isSuccessAuditCall reports whether call is handle.LogAuditEvent(...) carrying a success
// claim: not an event literal with `Success: false`.
func isSuccessAuditCall(call *ast.CallExpr, handle string) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "LogAuditEvent" {
		return false
	}
	if id, ok := sel.X.(*ast.Ident); !ok || id.Name != handle {
		return false
	}
	failed := false
	for _, a := range call.Args {
		ast.Inspect(a, func(n ast.Node) bool {
			kv, ok := n.(*ast.KeyValueExpr)
			if !ok {
				return true
			}
			if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Success" {
				if v, ok := kv.Value.(*ast.Ident); ok && v.Name == "false" {
					failed = true
				}
			}
			return true
		})
	}
	return !failed
}

// freeFunctionAuditBeforeWrite returns the hit for a free function whose success audit
// event, written through handle, textually precedes a later write through handle (or a
// package-local helper handed it), or false.
func freeFunctionAuditBeforeWrite(fset *token.FileSet, fd *ast.FuncDecl, handle, dir, file, key string, helpers map[string]bool) (auditBeforeWriteHit, bool) {
	var audits []token.Pos
	var lastWrite token.Pos
	var lastWriteName string
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if isSuccessAuditCall(call, handle) {
			audits = append(audits, call.Pos())
		}
		if h := helperWriteCall(call, dir, helpers, handle, ""); h != "" && call.Pos() > lastWrite {
			lastWrite, lastWriteName = call.Pos(), "helper "+h
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == handle &&
				atomicityWriteVerbRe.MatchString(sel.Sel.Name) && call.Pos() > lastWrite {
				lastWrite, lastWriteName = call.Pos(), sel.Sel.Name
			}
		}
		return true
	})
	for _, a := range audits {
		if a < lastWrite {
			return auditBeforeWriteHit{
				file: file, fn: key, widened: true,
				auditLine: fset.Position(a).Line, auditCall: "LogAuditEvent",
				writeLine: fset.Position(lastWrite).Line, writeCall: lastWriteName,
				viaHelper: strings.HasPrefix(lastWriteName, "helper "),
			}, true
		}
	}
	return auditBeforeWriteHit{}, false
}
