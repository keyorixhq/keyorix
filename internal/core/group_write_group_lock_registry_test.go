package core

// group_write_group_lock_registry_test.go — GRANT-GROUP-LOCK-1: the proof that
// every write in the core family that widens what a group confers (a role grant
// to the group, a member added to it) runs under a named lock DeleteGroup also
// holds, and that a group grant re-reads the group inside its write transaction.
// The check is derived from the code, not from a list of call sites.
//
// How the method list is shown complete: it is not written down. The test
// parses every interface method declared in internal/core/storage (the only way
// core reaches the database; transports reach storage only through core, see
// role_scope_guard_registry_test.go) and takes each method whose name contains
// "Group". A Get/List/Is method is a read. Every other one must be classified in
// groupWriteMethodClass, or the test fails: a new group writer (an
// UpdateGroupRoleScope, say) cannot appear without someone deciding its class.
// There is no group-role scope update method today.
//
// What it checks, for each call X.M(...) with M a "widen" method and X not the
// bare core receiver c (c.AddUserToGroup is the core entry point, not a write):
//   - the call is lexically inside a func literal passed to a lock DeleteGroup
//     holds: WithNamedLock(ctx, sodGrantLockKey("group", ...), ...), one of
//     groupLockWrappers (whose bodies are checked to take that key), or
//     withGroupProjectAdminGuardLocks (the lastAdminGuardLockKey named lock;
//     deleteGroupGuarded is checked to take it and the group key around its
//     DeleteGroup), OR
//   - the enclosing function is unexported and every call of it in the core
//     family is itself under such a lock (followed transitively), OR
//   - the enclosing function is in groupWriteLockExempt with its reason, and
//     the exemption's shape is checked.
//   - an AssignRoleToGroup* call is also preceded, in the same function, by
//     fence(ctx, X) and then requireGroupLiveOn(ctx, X, ...) on the same handle
//     X: the check that decides runs in the write transaction after its lock.
//
// What it does NOT check, and where that is covered instead:
//   - that storage AddUserToGroup refuses a missing or soft-deleted group on its
//     own handle (the membership's existence check): internal/storage is the
//     writer, and group_join_group_lock_test.go shows the refusal on SQLite and
//     Postgres for the native, SSO and SCIM split adds.
//   - that the lock is actually held at runtime (a WithNamedLock that returns
//     early, a lock lost with its session): group_grant_group_lock_test.go and
//     group_join_group_lock_test.go park each write at the group key.
//   - calls by a name other than the method's (a method value, an interface
//     wrapper): none exist in the core family today.
//   - "revoke" and "lifecycle" methods (see groupWriteMethodClass for why).
//   - shares to groups (ShareRecord rows naming a group): not a group method.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// groupWriteMethodClass classifies every storage method with "Group" in its
// name that is not a Get/List/Is read.
var groupWriteMethodClass = map[string]string{
	"AssignRoleToGroup":           "widen",
	"AssignRoleToGroupWithExpiry": "widen",
	"AddUserToGroup":              "widen",
	// A removal racing a delete leaves the group with less, and a restored group
	// comes back without the removed row, which is what the removal asked for.
	"RemoveRoleFromGroup": "revoke",
	"RemoveUserFromGroup": "revoke",
	// The group row itself: DeleteGroup and RestoreGroup are checked as the
	// holders of the lock (deleteGroupGuarded below, RestoreGroup's own
	// named_lock_overlap tests); CreateGroup makes a new id no delete can name
	// yet; UpdateGroupFields renames, it confers nothing.
	"CreateGroup":       "lifecycle",
	"DeleteGroup":       "lifecycle",
	"RestoreGroup":      "lifecycle",
	"UpdateGroupFields": "lifecycle",
}

// groupLockWrappers run their func argument under WithNamedLock with
// sodGrantLockKey("group", ...); the scan checks each body does.
var groupLockWrappers = map[string]bool{
	"withGroupJoinLocks":            true,
	"commitSCIMGroupSplitRemainder": true,
}

// deleteGuardWrapper takes lastAdminGuardLockKey as a named lock; DeleteGroup
// runs under it (checked), so a write under it is serialized with a delete.
const deleteGuardWrapper = "withGroupProjectAdminGuardLocks"

// groupWriteLockExempt: functions that widen a group outside a lock DeleteGroup
// holds, each for a reason checked by shape.
var groupWriteLockExempt = map[string]string{
	"ProvisionSCIMGroup": "adds members to the group it creates in the same transaction (the add's group id is the CreateGroup result's .ID): no delete can name the id before the commit",
}

// minGroupWidenSites is a tripwire against a scan that silently finds nothing:
// 8 widening calls exist today (2 grant, 6 membership).
const minGroupWidenSites = 8

func TestEveryGroupWriteChecksTheGroupUnderItsLock(t *testing.T) {
	g := guardrules.Rollout(t)
	paths, err := srcpath.CoreFamilyGoFiles()
	if err != nil {
		t.Fatal(err)
	}
	ifaceMethods := storageGroupMethods(t, filepath.Join(srcpath.RepoRoot(), "internal", "core", "storage"))
	if !slices.Contains(ifaceMethods, "AddUserToGroup") || !slices.Contains(ifaceMethods, "AssignRoleToGroup") {
		t.Fatalf("storage interface scan found %v: missing AddUserToGroup/AssignRoleToGroup, the scan is broken", ifaceMethods)
	}
	for _, m := range ifaceMethods {
		if isGroupReadMethod(m) {
			continue
		}
		if _, ok := groupWriteMethodClass[m]; !ok {
			g.Errorf("storage method %s writes group state and is not classified in groupWriteMethodClass: "+
				"decide whether it widens what the group confers (then it is checked) and say why", m)
		}
	}
	for m := range groupWriteMethodClass {
		if !slices.Contains(ifaceMethods, m) {
			g.Errorf("groupWriteMethodClass entry %s is no longer a storage method; remove it", m)
		}
	}
	res := scanGroupWrites(t, paths)
	if len(res.sites) < minGroupWidenSites {
		t.Fatalf("found only %d widening group write(s) (want >= %d): the scan is probably broken: %v",
			len(res.sites), minGroupWidenSites, res.sites)
	}
	t.Logf("group-lock registry: %d widening write(s): %v", len(res.sites), res.sites)
	for _, p := range res.problems {
		g.Errorf("%s", p)
	}
}

// TestGroupWriteRegistryScanCatchesSyntheticShapes is the scanner's own
// red/green: an add outside any lock, a helper called from one unlocked caller,
// a grant with no in-transaction group check and a check before the fence are
// found; a locked add, a helper only called under the lock and the core entry
// point on the receiver are not.
func TestGroupWriteRegistryScanCatchesSyntheticShapes(t *testing.T) {
	src := `package core
func (c *KeyorixCore) withGroupJoinLocks(ctx context.Context, u, g uint, fn func(ctx context.Context) error) error {
	return c.storage.WithNamedLock(ctx, sodGrantLockKey("group", g), fn)
}
func (c *KeyorixCore) commitSCIMGroupSplitRemainder(ctx context.Context, g uint, fn func() error) error {
	return c.storage.WithNamedLock(ctx, sodGrantLockKey("group", g), func(ctx context.Context) error { return fn() })
}
func (c *KeyorixCore) withGroupProjectAdminGuardLocks(ctx context.Context, g uint, fn func(ctx context.Context) error) error {
	return c.storage.WithNamedLock(ctx, lastAdminGuardLockKey, fn)
}
func (c *KeyorixCore) deleteGroupGuarded(ctx context.Context, id uint) error {
	return c.withGroupProjectAdminGuardLocks(ctx, id, func(ctx context.Context) error {
		return c.storage.WithNamedLock(ctx, sodGrantLockKey("group", id), func(ctx context.Context) error {
			return c.storage.WithTransaction(ctx, func(tx Storage) error { return tx.DeleteGroup(ctx, id) })
		})
	})
}
func (c *KeyorixCore) Unlocked(ctx context.Context) error {
	return c.storage.WithTransaction(ctx, func(tx Storage) error { return tx.AddUserToGroup(ctx, 1, 2, 0) })
}
func (c *KeyorixCore) Locked(ctx context.Context) error {
	return c.withGroupJoinLocks(ctx, 1, 2, func(ctx context.Context) error { return helperOK(ctx, c.storage) })
}
func helperOK(ctx context.Context, tx Storage) error { return tx.AddUserToGroup(ctx, 1, 2, 0) }
func helperBad(ctx context.Context, tx Storage) error { return tx.AddUserToGroup(ctx, 1, 2, 0) }
func (c *KeyorixCore) CallsHelperBad(ctx context.Context) error {
	if err := c.withGroupJoinLocks(ctx, 1, 2, func(ctx context.Context) error { return helperBad(ctx, c.storage) }); err != nil {
		return err
	}
	return helperBad(ctx, c.storage)
}
func (c *KeyorixCore) EntryPoint(ctx context.Context) error { return c.AddUserToGroup(ctx, 0, false, 1, 2, 0) }
func (c *KeyorixCore) grantNoCheck(ctx context.Context) error {
	return c.storage.WithNamedLock(ctx, sodGrantLockKey("group", 2), func(ctx context.Context) error {
		return c.storage.WithTransaction(ctx, func(tx Storage) error {
			if err := fence(ctx, tx); err != nil { return err }
			return tx.AssignRoleToGroup(ctx, 2, 3, Scope{})
		})
	})
}
func (c *KeyorixCore) grantCheckBeforeFence(ctx context.Context) error {
	return c.storage.WithNamedLock(ctx, sodGrantLockKey("group", 2), func(ctx context.Context) error {
		return c.storage.WithTransaction(ctx, func(tx Storage) error {
			if err := requireGroupLiveOn(ctx, tx, 2); err != nil { return err }
			if err := fence(ctx, tx); err != nil { return err }
			return tx.AssignRoleToGroup(ctx, 2, 3, Scope{})
		})
	})
}
func (c *KeyorixCore) grantOK(ctx context.Context) error {
	return c.storage.WithNamedLock(ctx, sodGrantLockKey("group", 2), func(ctx context.Context) error {
		return c.storage.WithTransaction(ctx, func(tx Storage) error {
			if err := fence(ctx, tx); err != nil { return err }
			if err := requireGroupLiveOn(ctx, tx, 2); err != nil { return err }
			return tx.AssignRoleToGroup(ctx, 2, 3, Scope{})
		})
	})
}
`
	path := filepath.Join(t.TempDir(), "synthetic.go")
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	res := scanGroupWrites(t, []string{path})
	got := strings.Join(res.problems, "\n")
	for _, want := range []string{"Unlocked: AddUserToGroup", "helperBad: AddUserToGroup", "grantNoCheck: AssignRoleToGroup", "grantCheckBeforeFence: AssignRoleToGroup"} {
		if !strings.Contains(got, want) {
			t.Errorf("scan did not flag %q; problems:\n%s", want, got)
		}
	}
	for _, spared := range []string{"helperOK", "Locked", "EntryPoint", "grantOK", "deleteGroupGuarded"} {
		if strings.Contains(got, spared+":") {
			t.Errorf("scan flagged %q, which is under the lock; problems:\n%s", spared, got)
		}
	}
	if len(res.sites) != 6 {
		t.Errorf("sites = %v, want the 6 widening calls", res.sites)
	}

	// The holder half: a DeleteGroup outside the group key is reported.
	bad := strings.Replace(src, `return c.storage.WithNamedLock(ctx, sodGrantLockKey("group", id), func(ctx context.Context) error {
			return c.storage.WithTransaction(ctx, func(tx Storage) error { return tx.DeleteGroup(ctx, id) })
		})`, `return c.storage.WithTransaction(ctx, func(tx Storage) error { return tx.DeleteGroup(ctx, id) })`, 1)
	if bad == src {
		t.Fatal("fixture: the DeleteGroup rewrite did not apply")
	}
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(scanGroupWrites(t, []string{path}).problems, "\n"); !strings.Contains(got, "deleteGroupGuarded: DeleteGroup") {
		t.Errorf("a DeleteGroup outside the group key was not reported; problems:\n%s", got)
	}
}

func isGroupReadMethod(m string) bool {
	return strings.HasPrefix(m, "Get") || strings.HasPrefix(m, "List") || strings.HasPrefix(m, "Is") || strings.HasPrefix(m, "Count")
}

// storageGroupMethods returns the sorted names of interface methods declared in
// the non-test .go files of dir whose name contains "Group".
// dir-listing-ok: it lists internal/core/storage, the storage interface package, not core's sources.
func storageGroupMethods(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	fset := token.NewFileSet()
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, n), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", n, err)
		}
		ast.Inspect(f, func(node ast.Node) bool {
			it, ok := node.(*ast.InterfaceType)
			if !ok {
				return true
			}
			for _, m := range it.Methods.List {
				for _, name := range m.Names {
					if strings.Contains(name.Name, "Group") && !slices.Contains(out, name.Name) {
						out = append(out, name.Name)
					}
				}
			}
			return true
		})
	}
	slices.Sort(out)
	return out
}

type groupWriteScan struct {
	sites    []string // "fn: Method" for every widening call
	problems []string
}

type groupCallSite struct {
	fd   *ast.FuncDecl
	call *ast.CallExpr
}

// scanGroupWrites parses the given non-test .go files and checks every widening
// group write (see the file comment).
func scanGroupWrites(t *testing.T, paths []string) groupWriteScan {
	t.Helper()
	fset := token.NewFileSet()
	var funcs []*ast.FuncDecl
	for _, path := range paths {
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
				funcs = append(funcs, fd)
			}
		}
	}
	// Every call in the core family, by callee name, for the transitive step.
	callers := map[string][]groupCallSite{}
	byName := map[string]*ast.FuncDecl{}
	for _, fd := range funcs {
		byName[fd.Name.Name] = fd
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if name := calleeName(call); name != "" {
					callers[name] = append(callers[name], groupCallSite{fd, call})
				}
			}
			return true
		})
	}
	var res groupWriteScan
	where := func(fd *ast.FuncDecl, call *ast.CallExpr) string {
		p := fset.Position(call.Pos())
		return filepath.Base(p.Filename) + ":" + strconv.Itoa(p.Line)
	}

	// The wrappers take the locks they are trusted for.
	for w := range groupLockWrappers {
		if fd := byName[w]; fd != nil && !takesNamedLock(fd.Body, isGroupKeyArg) {
			res.problems = append(res.problems, w+": a groupLockWrappers entry no longer takes WithNamedLock(sodGrantLockKey(\"group\", ...))")
		}
	}
	if fd := byName[deleteGuardWrapper]; fd != nil && !takesNamedLock(fd.Body, isIdentArg("lastAdminGuardLockKey")) {
		res.problems = append(res.problems, deleteGuardWrapper+": no longer takes WithNamedLock(lastAdminGuardLockKey)")
	}

	var held func(site groupCallSite, seen map[string]bool) bool
	held = func(site groupCallSite, seen map[string]bool) bool {
		if underLock(site.fd, site.call, true) {
			return true
		}
		name := site.fd.Name.Name
		if ast.IsExported(name) || seen[name] || len(callers[name]) == 0 {
			return false
		}
		seen[name] = true
		defer delete(seen, name)
		for _, c := range callers[name] {
			if c.fd.Name.Name == name || !held(c, seen) {
				return false
			}
		}
		return true
	}

	deleteSeen := false
	for _, fd := range funcs {
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || isBareIdent(sel.X, "c") {
				return true
			}
			m, name := sel.Sel.Name, fd.Name.Name
			if m == "DeleteGroup" && name == "deleteGroupGuarded" {
				deleteSeen = true
				if !underLock(fd, call, false) || !underWrapper(fd, call, deleteGuardWrapper) {
					res.problems = append(res.problems, name+": DeleteGroup at "+where(fd, call)+
						" is not under both "+deleteGuardWrapper+" and WithNamedLock(sodGrantLockKey(\"group\", id)): the writes below trust it to hold both")
				}
				return true
			}
			if groupWriteMethodClass[m] != "widen" {
				return true
			}
			res.sites = append(res.sites, name+": "+m)
			if reason, ok := groupWriteLockExempt[name]; ok {
				if !exemptShapeHolds(fd, call) {
					res.problems = append(res.problems, name+": "+m+" at "+where(fd, call)+
						" is exempt (\""+reason+"\") but its group id is not the .ID of a CreateGroup result in the same function")
				}
			} else if !held(groupCallSite{fd, call}, map[string]bool{}) {
				res.problems = append(res.problems, name+": "+m+" at "+where(fd, call)+
					" widens a group outside a lock DeleteGroup holds: run it under WithNamedLock(sodGrantLockKey(\"group\", id)) "+
					"(withGroupJoinLocks for a membership) so a concurrent delete is serialized, or justify an entry in groupWriteLockExempt")
			}
			if strings.HasPrefix(m, "AssignRoleToGroup") && !checksGroupInTxBefore(fd, call) {
				res.problems = append(res.problems, name+": "+m+" at "+where(fd, call)+
					" is not preceded by fence(ctx, tx) and then requireGroupLiveOn(ctx, tx, groupID) on the same handle: "+
					"a group deleted before the lock was taken would still receive the grant")
			}
			return true
		})
	}
	if !deleteSeen {
		res.problems = append(res.problems, "deleteGroupGuarded: no DeleteGroup write found; the lock the widening writes rely on is no longer shown to be held by the delete")
	}
	return res
}

func isGroupKeyArg(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok || calleeName(call) != "sodGrantLockKey" || len(call.Args) == 0 {
		return false
	}
	lit, ok := call.Args[0].(*ast.BasicLit)
	return ok && lit.Value == `"group"`
}

func isIdentArg(name string) func(ast.Expr) bool {
	return func(e ast.Expr) bool { return isBareIdent(e, name) }
}

// takesNamedLock reports whether body calls WithNamedLock(ctx, key, ...) with
// a key accepted by isKey.
func takesNamedLock(body ast.Node, isKey func(ast.Expr) bool) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && calleeName(call) == "WithNamedLock" && len(call.Args) >= 2 && isKey(call.Args[1]) {
			found = true
		}
		return !found
	})
	return found
}

// underLock reports whether target lies inside a func literal passed to
// WithNamedLock with the group key or to a groupLockWrappers entry, or (when
// deleteGuard) to deleteGuardWrapper.
func underLock(fd *ast.FuncDecl, target *ast.CallExpr, deleteGuard bool) bool {
	return inFuncLitArgOf(fd, target, func(call *ast.CallExpr) bool {
		name := calleeName(call)
		switch {
		case name == "WithNamedLock":
			return len(call.Args) >= 2 && isGroupKeyArg(call.Args[1])
		case groupLockWrappers[name]:
			return true
		default:
			return deleteGuard && name == deleteGuardWrapper
		}
	})
}

func underWrapper(fd *ast.FuncDecl, target *ast.CallExpr, wrapper string) bool {
	return inFuncLitArgOf(fd, target, func(call *ast.CallExpr) bool { return calleeName(call) == wrapper })
}

func inFuncLitArgOf(fd *ast.FuncDecl, target *ast.CallExpr, isLock func(*ast.CallExpr) bool) bool {
	found := false
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || found || !isLock(call) {
			return !found
		}
		for _, a := range call.Args {
			if lit, ok := a.(*ast.FuncLit); ok && lit.Pos() <= target.Pos() && target.End() <= lit.End() {
				found = true
			}
		}
		return !found
	})
	return found
}

// checksGroupInTxBefore: in fd, a call fence(_, X) precedes a call
// requireGroupLiveOn(_, X, ...), which precedes write (X.AssignRoleToGroup*).
func checksGroupInTxBefore(fd *ast.FuncDecl, write *ast.CallExpr) bool {
	recv, ok := write.Fun.(*ast.SelectorExpr).X.(*ast.Ident)
	if !ok {
		return false
	}
	var fencePos, checkPos token.Pos
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || call.Pos() >= write.Pos() || len(call.Args) < 2 || !isBareIdent(call.Args[1], recv.Name) {
			return true
		}
		switch calleeName(call) {
		case "fence":
			if fencePos == token.NoPos {
				fencePos = call.Pos()
			}
		case "requireGroupLiveOn":
			if fencePos != token.NoPos && checkPos == token.NoPos {
				checkPos = call.Pos()
			}
		}
		return true
	})
	return checkPos != token.NoPos
}

// exemptShapeHolds: the write's group id argument is X.ID, and X is assigned
// from a CreateGroup call in the same function.
func exemptShapeHolds(fd *ast.FuncDecl, write *ast.CallExpr) bool {
	if len(write.Args) < 3 {
		return false
	}
	sel, ok := write.Args[2].(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "ID" {
		return false
	}
	x, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	created := false
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Lhs) == 0 || len(as.Rhs) != 1 || !isBareIdent(as.Lhs[0], x.Name) {
			return true
		}
		if call, ok := as.Rhs[0].(*ast.CallExpr); ok && calleeName(call) == "CreateGroup" {
			created = true
		}
		return true
	})
	return created
}
