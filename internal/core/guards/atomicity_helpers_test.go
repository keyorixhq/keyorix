// atomicity_helpers_test.go — the helper-following half of the atomicity guard
// (CORE-ERRORS-TAILS-1 item 4, #5334).
//
// The scanners in atomicity_guard_test.go walk only methods on *KeyorixCore and
// *AnomalyDetector, and count only c.storage.<Write> and c.<Write> calls. A write
// moved into a package-local helper -- `insertThingRow(ctx, c.storage, ...)` -- is
// therefore invisible: the helper is not a walked receiver, and the call to it is
// neither a storage selector nor a c.<Write> call. A function whose second write
// sits behind such a helper shows ONE write and never reaches the 2-write threshold;
// a success audit event written before a helper-wrapped write is not "before a
// write" at all.
//
// What this resolves, ONE level deep:
//
//   - a helper is a package-level function (no receiver) in the same package
//     directory as the caller whose body calls a write-verb method (the same
//     atomicityWriteVerbRe) on one of its own storage.Storage-typed parameters (or on
//     a parameter of a func literal in its body, which is how a WithTransaction
//     closure receives its tx), on a *KeyorixCore parameter, or on
//     <*KeyorixCore parameter>.storage;
//
//   - a call to such a helper counts as ONE write, wherever the helper's own writes
//     sit: a helper that opens its own WithTransaction is one commit, so two of them
//     in one function are two commits and are reported like two c.storage writes;
//
//   - the call counts only when it hands the helper the core's own storage handle: an
//     argument that is `c` or `<x>.storage`. A helper called with a transaction handle
//     (`seedThing(ctx, tx, ...)`) is inside the caller's transaction by construction
//     and is not a write outside one.
//
//   - writes inside a besteffort.Run closure do not make a function a helper (they are
//     post-commit hygiene that is allowed to fail; see helperPerformsWrite).
//
// Findings that exist only because of this widening are reported through
// guardrules.Rollout (docs/guard-rollout.d/): report-only until a green nightly on
// main, then blocking, so an open PR that already holds the new shape is not failed
// by a rule it could not have known. Findings the old scan also made stay blocking.
//
// What it does not see, on purpose, each a way for the guard to stay quiet:
//
//   - a helper that calls another helper (one level, not a call graph): the inner write
//     is attributed to nobody. List such a chain's outer helper in the ledger if it
//     matters, or flatten it;
//   - methods on receivers other than the two walked ones (accessReviewResolver and
//     similar), and function values passed around (`fn := insertThing; fn(...)`);
//   - a handle aliased before the call (`st := c.storage; helper(ctx, st)`): only the
//     literal `c` and `<x>.storage` argument shapes are recognised;
//   - a helper in another package: the match is by name inside the caller's directory.
//
// A helper name shadowed by a local variable or parameter of the same name would be
// attributed to the package-level function; the guard prefers that false positive
// (a ledger row with a reason) to missing a write.
package guards

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// atomicityHelperKey identifies a package-level function by directory and name.
func atomicityHelperKey(dir, name string) string { return dir + "\x00" + name }

// loadAtomicityHelpers returns the set of write-performing package-level helpers of
// every directory in files, keyed by atomicityHelperKey.
func loadAtomicityHelpers(t testing.TB, files []string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	fset := token.NewFileSet()
	for _, p := range files {
		if strings.Contains(filepath.Base(p), "generated") {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("atomicity guard: cannot parse %s: %v", p, err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Recv != nil || fd.Body == nil {
				continue
			}
			if helperPerformsWrite(fd) {
				out[atomicityHelperKey(filepath.Dir(p), fd.Name.Name)] = true
			}
		}
	}
	return out
}

// helperPerformsWrite reports whether fd calls a write verb on a storage handle it
// received: a storage.Storage parameter (its own, or a func literal's), or the core.
func helperPerformsWrite(fd *ast.FuncDecl) bool {
	storageIdents := map[string]bool{}
	coreIdents := map[string]bool{}
	collect := func(ft *ast.FuncType) {
		if ft == nil || ft.Params == nil {
			return
		}
		for _, field := range ft.Params.List {
			isStorage, isCore := isStorageType(field.Type), atomicityExprStr(field.Type) == "*KeyorixCore"
			for _, n := range field.Names {
				if isStorage {
					storageIdents[n.Name] = true
				}
				if isCore {
					coreIdents[n.Name] = true
				}
			}
		}
	}
	collect(fd.Type)
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if fl, ok := n.(*ast.FuncLit); ok {
			collect(fl.Type)
		}
		return true
	})

	writes := false
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || writes {
			return !writes
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		// A write inside besteffort.Run is post-commit hygiene whose failure is
		// swallowed by design (the besteffort guards own it): it makes no atomicity
		// claim, so a helper whose only writes are such does not count (purgeStepUpGrants).
		if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "besteffort" && sel.Sel.Name == "Run" {
			return false
		}
		if !atomicityWriteVerbRe.MatchString(sel.Sel.Name) {
			return true
		}
		switch x := sel.X.(type) {
		case *ast.Ident:
			writes = storageIdents[x.Name] || coreIdents[x.Name]
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && x.Sel.Name == "storage" && coreIdents[id.Name] {
				writes = true
			}
		}
		return !writes
	})
	return writes
}

// isStorageType matches the storage.Storage parameter type.
func isStorageType(e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "storage" && sel.Sel.Name == "Storage"
}

// helperWriteCall returns the helper's name when call is a call to a write-performing
// package-local helper made with the core's own storage handle (see the file header),
// and "" otherwise.
func helperWriteCall(call *ast.CallExpr, dir string, helpers map[string]bool, ident, field string) string {
	id, ok := call.Fun.(*ast.Ident)
	if !ok || !helpers[atomicityHelperKey(dir, id.Name)] {
		return ""
	}
	for _, a := range call.Args {
		switch x := a.(type) {
		case *ast.Ident:
			if x.Name == ident {
				return id.Name
			}
		case *ast.SelectorExpr:
			if x.Sel.Name == field {
				return id.Name
			}
		}
	}
	return ""
}
