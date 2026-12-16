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
// What this resolves, up to atomicityHelperDepth (3) helper calls deep:
//
//   - a helper is a package-level function (no receiver) in the same package
//     directory as the caller whose body calls a write-verb method (the same
//     atomicityWriteVerbRe) on one of its own storage.Storage-typed parameters (or on
//     a parameter of a func literal in its body, which is how a WithTransaction
//     closure receives its tx), on a *KeyorixCore parameter, or on
//     <*KeyorixCore parameter>.storage; or that hands such a handle of its own to
//     another helper (caller -> h1 -> h2 -> h3, h3 writing). The chain is followed for
//     at most 3 helpers, one level per round of loadAtomicityHelpers, so a call cycle
//     ends with the rounds; a write 4 helpers down is not attributed to the caller;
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
//   - a chain of more than atomicityHelperDepth helpers, or a helper that passes the
//     handle on through an alias or a struct field;
//   - function values passed around (`fn := insertThing; fn(...)`);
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

// atomicityHelperDepth bounds how many helper calls a write may sit behind and still
// be attributed to the caller: caller -> h1 -> h2 -> h3, where h3 writes directly.
const atomicityHelperDepth = 3

// helperDecl is one package-level function with a body, the candidates for the set
// loadAtomicityHelpers computes.
type helperDecl struct {
	key           string
	fd            *ast.FuncDecl
	storageIdents map[string]bool // storage.Storage parameters of fd and of func literals in its body
	coreIdents    map[string]bool // *KeyorixCore parameters of the same
}

// loadAtomicityHelpers returns the set of write-performing package-level helpers of
// every directory in files, keyed by atomicityHelperKey. A helper is one that writes
// itself (depth 1) or hands its own storage handle to a helper already in the set; the
// set is grown one level per round for atomicityHelperDepth rounds, each round reading
// only the previous round's set, so the result does not depend on declaration order and
// a call cycle (a -> b -> a) cannot loop: a cycle adds nothing a round has not added.
func loadAtomicityHelpers(t testing.TB, files []string) map[string]bool {
	t.Helper()
	var decls []helperDecl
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
			s, c := helperHandles(fd)
			decls = append(decls, helperDecl{key: atomicityHelperKey(filepath.Dir(p), fd.Name.Name), fd: fd, storageIdents: s, coreIdents: c})
		}
	}
	out := map[string]bool{}
	for _, d := range decls {
		if helperPerformsWrite(d) {
			out[d.key] = true
		}
	}
	for depth := 2; depth <= atomicityHelperDepth; depth++ {
		var added []string
		for _, d := range decls {
			if !out[d.key] && helperCallsHelper(d, out) {
				added = append(added, d.key)
			}
		}
		for _, k := range added {
			out[k] = true
		}
		if len(added) == 0 {
			break
		}
	}
	return out
}

// helperHandles collects the storage handles fd receives: its storage.Storage and
// *KeyorixCore parameters, and those of func literals in its body (how a
// WithTransaction closure receives its tx).
func helperHandles(fd *ast.FuncDecl) (storageIdents, coreIdents map[string]bool) {
	storageIdents, coreIdents = map[string]bool{}, map[string]bool{}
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
	return storageIdents, coreIdents
}

// isBestEffortRun matches a besteffort.Run(...) call. A write inside one is post-commit
// hygiene whose failure is swallowed by design (the besteffort guards own it): it makes
// no atomicity claim, so a helper whose only writes are such does not count
// (purgeStepUpGrants), and a helper reached only from inside one does not either.
func isBestEffortRun(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "besteffort" && sel.Sel.Name == "Run"
}

// helperPerformsWrite reports whether d calls a write verb on a storage handle it
// received: a storage.Storage parameter (its own, or a func literal's), or the core.
func helperPerformsWrite(d helperDecl) bool {
	writes := false
	ast.Inspect(d.fd.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || writes {
			return !writes
		}
		if isBestEffortRun(call) {
			return false
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !atomicityWriteVerbRe.MatchString(sel.Sel.Name) {
			return true
		}
		switch x := sel.X.(type) {
		case *ast.Ident:
			writes = d.storageIdents[x.Name] || d.coreIdents[x.Name]
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && x.Sel.Name == "storage" && d.coreIdents[id.Name] {
				writes = true
			}
		}
		return !writes
	})
	return writes
}

// helperCallsHelper reports whether d hands one of its own storage handles (a
// storage.Storage parameter, a *KeyorixCore parameter, or <core parameter>.storage) to
// a package-local function already known to write. Same directory only, as for a
// caller (helperWriteCall).
func helperCallsHelper(d helperDecl, known map[string]bool) bool {
	dir, _, _ := strings.Cut(d.key, "\x00")
	found := false
	ast.Inspect(d.fd.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || found {
			return !found
		}
		if isBestEffortRun(call) {
			return false
		}
		id, ok := call.Fun.(*ast.Ident)
		if !ok || !known[atomicityHelperKey(dir, id.Name)] {
			return true
		}
		for _, a := range call.Args {
			switch x := a.(type) {
			case *ast.Ident:
				found = found || d.storageIdents[x.Name] || d.coreIdents[x.Name]
			case *ast.SelectorExpr:
				if base, ok := x.X.(*ast.Ident); ok && x.Sel.Name == "storage" && d.coreIdents[base.Name] {
					found = true
				}
			}
		}
		return !found
	})
	return found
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
