package guards

// legal_hold_ordered_deleters_guard_test.go — LEGALHOLD-PURGE-LOCK-1, the
// default-ci guard of INV-CORE-legal-hold-place-ordered-against-audit-purge.
//
// The defect class: a hard-delete that checks the legal hold inside its own
// transaction but without legalHoldLockKey. On PostgreSQL (READ COMMITTED) a hold
// committed between that check and the delete goes unseen, and the rows are
// destroyed under the hold. PurgeAuditLogs had the lock; the soft-delete purge,
// the data-retention purge and the JIT expiry sweeps did not. The behavioural
// proof is the pg-gated legal_hold_purge_paths_lock_test.go; this guard is the
// static half that also runs without a DSN.
//
// What it asserts, over every non-test file of package core (and the rest of
// its family, srcpath.CoreFamilyGoFiles):
//
//	(a) refuseUnderLegalHoldInTx takes legalHoldLockKey before it reads the hold;
//	(b) PlaceLegalHold takes legalHoldLockKey before it inserts the hold;
//	(c) no other function reads the hold through a transaction handle (any
//	    receiver but c.storage): an in-transaction hold read goes through (a);
//	(d) every bulk delete (a storage call named Purge*, Prune*, DeleteExpired* or
//	    Delete*Before) is preceded by a call to refuseUnderLegalHoldInTx inside a
//	    function literal (the transaction body) that also contains the delete,
//	    unless the enclosing function is in legalHoldExemptDeleters with a reason.
//
// What it does NOT see: a delete whose storage method is named outside those
// four shapes (a new shape must be added to bulkDeleteName), a delete issued
// outside package core (server/ calls none today), and whether the hold check
// and the delete really share one database transaction (the pg-gated tests show
// that for the current callers).

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// bulkDeleteName matches the storage methods that hard-delete records in bulk.
var bulkDeleteName = regexp.MustCompile(`^(Purge\w+|Prune\w+|DeleteExpired\w+|Delete\w+Before)$`)

const legalHoldRefuseHelper = "refuseUnderLegalHoldInTx"

// legalHoldExemptDeleter is a core function whose bulk delete is outside a legal
// hold's scope. reason cites the doc or code line that puts it outside.
type legalHoldExemptDeleter struct{ reason string }

var legalHoldExemptDeleters = map[string]legalHoldExemptDeleter{}

var legalHoldExemptDeleterReg = mapRegistry[legalHoldExemptDeleter]{table: legalHoldExemptDeleters, label: "legalHoldExemptDeleters"}

func registerLegalHoldExemptDeleter(funcName string, e legalHoldExemptDeleter) {
	legalHoldExemptDeleterReg.add(funcName, e)
}

type lhFile struct {
	name string
	file *ast.File
}

func lhParseCore(t *testing.T) (*token.FileSet, []lhFile) {
	t.Helper()
	fset := token.NewFileSet()
	paths, err := srcpath.CoreFamilyGoFiles()
	require.NoError(t, err)
	var files []lhFile
	for _, p := range paths {
		src, err := os.ReadFile(p)
		require.NoError(t, err)
		f, err := parser.ParseFile(fset, p, src, 0)
		require.NoError(t, err)
		files = append(files, lhFile{name: filepath.Base(p), file: f})
	}
	require.Greater(t, len(files), 100, "package core was not found: the guard checks nothing")
	return fset, files
}

// lhCalleeName returns the method or function name a call invokes.
func lhCalleeName(ce *ast.CallExpr) string {
	switch fn := ce.Fun.(type) {
	case *ast.SelectorExpr:
		return fn.Sel.Name
	case *ast.Ident:
		return fn.Name
	}
	return ""
}

// lhReceiver reports whether a selector call's receiver is c.storage (the
// non-transactional handle) and whether it is the core receiver c itself.
func lhReceiver(ce *ast.CallExpr) (onCoreStorage, onCore bool) {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return false, false
	}
	switch x := sel.X.(type) {
	case *ast.Ident:
		return false, x.Name == "c"
	case *ast.SelectorExpr:
		id, ok := x.X.(*ast.Ident)
		return ok && id.Name == "c" && x.Sel.Name == "storage", false
	}
	return false, false
}

func lhIsLegalHoldLock(ce *ast.CallExpr) bool {
	if lhCalleeName(ce) != "lockNamedKeysInTxOn" {
		return false
	}
	for _, a := range ce.Args {
		if id, ok := a.(*ast.Ident); ok && id.Name == "legalHoldLockKey" {
			return true
		}
	}
	return false
}

func lhFindFunc(t *testing.T, files []lhFile, name string) *ast.FuncDecl {
	t.Helper()
	for _, f := range files {
		for _, d := range f.file.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == name && fd.Body != nil {
				return fd
			}
		}
	}
	t.Fatalf("function %s not found in package core", name)
	return nil
}

// lhFirstPos returns the position of the first call in body matching pred.
func lhFirstPos(body ast.Node, pred func(*ast.CallExpr) bool) token.Pos {
	pos := token.NoPos
	ast.Inspect(body, func(n ast.Node) bool {
		if ce, ok := n.(*ast.CallExpr); ok && pred(ce) && (pos == token.NoPos || ce.Pos() < pos) {
			pos = ce.Pos()
		}
		return true
	})
	return pos
}

func TestLegalHoldRefuseHelper_TakesTheLockBeforeTheRead(t *testing.T) {
	_, files := lhParseCore(t)
	h := lhFindFunc(t, files, legalHoldRefuseHelper)
	lock := lhFirstPos(h.Body, lhIsLegalHoldLock)
	read := lhFirstPos(h.Body, func(ce *ast.CallExpr) bool { return lhCalleeName(ce) == "GetActiveLegalHold" })
	require.True(t, lock.IsValid(), "%s must take legalHoldLockKey", legalHoldRefuseHelper)
	require.True(t, read.IsValid(), "%s must read the hold", legalHoldRefuseHelper)
	require.Less(t, lock, read, "%s must take legalHoldLockKey BEFORE it reads the hold: "+
		"a read before the lock misses a hold committed after it on PostgreSQL", legalHoldRefuseHelper)

	place := lhFindFunc(t, files, "PlaceLegalHold")
	lock = lhFirstPos(place.Body, lhIsLegalHoldLock)
	insert := lhFirstPos(place.Body, func(ce *ast.CallExpr) bool { return lhCalleeName(ce) == "CreateLegalHold" })
	require.True(t, lock.IsValid() && insert.IsValid() && lock < insert,
		"PlaceLegalHold must take legalHoldLockKey before it inserts the hold: the deleters' lock "+
			"orders nothing unless the placement takes the same key")
}

func TestLegalHold_InTransactionReadsGoThroughTheLockedHelper(t *testing.T) {
	fset, files := lhParseCore(t)
	var bad []string
	for _, f := range files {
		for _, d := range f.file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Name.Name == legalHoldRefuseHelper {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				ce, ok := n.(*ast.CallExpr)
				if !ok || lhCalleeName(ce) != "GetActiveLegalHold" {
					return true
				}
				if onStorage, onCore := lhReceiver(ce); !onStorage && !onCore {
					bad = append(bad, fset.Position(ce.Pos()).String()+" in "+fd.Name.Name)
				}
				return true
			})
		}
	}
	require.Empty(t, bad, "a hold read through a transaction handle must go through %s, which takes "+
		"legalHoldLockKey first; an unlocked in-transaction read misses a hold committed after it on PostgreSQL "+
		"(INV-CORE-legal-hold-place-ordered-against-audit-purge)", legalHoldRefuseHelper)
}

func TestLegalHold_EveryBulkDeleteIsOrderedOrExempt(t *testing.T) {
	g := guardrules.Rollout(t)
	fset, files := lhParseCore(t)
	var bad []string
	checked, guarded := 0, map[string]bool{}
	usedExempt := map[string]bool{}
	for _, f := range files {
		for _, d := range f.file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			// Every function literal in fd that calls the helper, with the
			// helper's position: a delete inside one of them, after that
			// position, is ordered against a placement.
			type lit struct {
				node   *ast.FuncLit
				refuse token.Pos
			}
			var lits []lit
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if fl, ok := n.(*ast.FuncLit); ok {
					if p := lhFirstPos(fl.Body, func(ce *ast.CallExpr) bool { return lhCalleeName(ce) == legalHoldRefuseHelper }); p.IsValid() {
						lits = append(lits, lit{fl, p})
					}
				}
				return true
			})
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				ce, ok := n.(*ast.CallExpr)
				if !ok || !bulkDeleteName.MatchString(lhCalleeName(ce)) {
					return true
				}
				if _, onCore := lhReceiver(ce); onCore {
					return true // a core method (checked where it is declared), not a storage call
				}
				checked++
				for _, l := range lits {
					if l.node.Pos() <= ce.Pos() && ce.End() <= l.node.End() && l.refuse < ce.Pos() {
						guarded[fd.Name.Name] = true
						return true
					}
				}
				if _, ok := legalHoldExemptDeleters[fd.Name.Name]; ok {
					usedExempt[fd.Name.Name] = true
					return true
				}
				bad = append(bad, fset.Position(ce.Pos()).String()+" "+fd.Name.Name+" -> "+lhCalleeName(ce))
				return true
			})
		}
	}
	sort.Strings(bad)
	require.Empty(g, bad, "a bulk hard-delete must run after %s in the same transaction body (it takes "+
		"legalHoldLockKey, so a hold placed concurrently is either seen or waits for the delete to commit), or its "+
		"function must be registered as outside the hold's scope with registerLegalHoldExemptDeleter in its own "+
		"legal_hold_exempt_deleter_entry_<slug>_test.go file, citing why", legalHoldRefuseHelper)

	// Scanner sanity: the five ordered deleters are seen as ordered, so a green
	// result is not a scanner that matched nothing.
	for _, want := range []string{"PurgeAuditLogs", "PurgeExpiredSoftDeletes", "PurgeExpiredComplianceRecords",
		"RemoveExpiredRoleGrants", "RemoveExpiredShares"} {
		require.True(g, guarded[want], "%s is no longer seen as a hold-ordered deleter: it lost its %s call, or the scanner broke", want, legalHoldRefuseHelper)
	}
	require.GreaterOrEqual(g, checked, 13, "fewer bulk-delete calls than at writing (17): the scanner broke")

	// A stale exemption (the function no longer deletes, or now takes the lock)
	// is removed, so the registry lists only real exemptions.
	for name := range legalHoldExemptDeleters {
		require.True(g, usedExempt[name], "legalHoldExemptDeleters row %q is stale: delete its entry file", name)
	}
}
