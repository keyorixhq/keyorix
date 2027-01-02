package guards

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// INFOSEC-ACCOUNT-STATE-RACE-1 item 3 (FABLE-INFOSEC-RACE-1 4.9 registry 1,
// decision D-1). The plain SetAccountState writes whatever state it is given,
// whatever the row holds now. A caller that decided that state from a user row
// read before its transaction writes back a stale decision over a SuspendUser
// that committed in between: the C12 race (ChangePassword, the setup-link
// consume and the password-expiry gate all did this). Such a caller must use
// SetAccountStateIfMatches with the state it read, and re-decide on a mismatch.
//
// This guard makes every remaining plain caller an explicit, checked decision:
// each function in the repository's non-test Go sources that calls a method named
// SetAccountState is listed in plainSetAccountStateCallers with a class the guard verifies from the body:
//
//   - "locked:<reason>": the function calls LockUserForUpdate, so the state it
//     writes is decided on the row as it is now, inside the write's transaction;
//   - "fixed:<reason>": every plain SetAccountState call in it passes a constant
//     Account* state, so the state is not derived from a read (the reason says
//     why overwriting a concurrent change is still right).
//
// A new plain caller is red until it is one of these; the usual fix is the
// conditional form, which this guard does not report. Stale rows are red too.
// Function literals count toward their enclosing declaration. The scan covers the
// whole repository (plainSetAccountStateSources), not only the core family, so a
// new caller in server/admin or any other package is red too (ACCOUNT-STATE-TAILS-1);
// a method itself named SetAccountState (a storage wrapper forwarding the call,
// faultstorage, storagetest.HookStore) decides nothing and is not a caller. Rows
// of internal/core are keyed "file.go:Func", all others by repository path. Blind
// spots: a write through a raw gorm handle, a storage method of another name,
// _test.go files, web/ and testdata/, and whether a "fixed:" reason is true.
var plainSetAccountStateCallers = map[string]string{
	"account_state.go:setAccountStateInTx":                        "locked:the shared state-transition helper (SuspendUser, ReactivateUser, RequirePasswordReset, MigrateUserToMachine, ReissueOneTimePassword) locks the row and applies its blocked-state rules to the locked row before writing the caller's state",
	"users.go:RestoreUser":                                        "fixed:password_reset_required on an account that was deleted; tx.RestoreUser's UPDATE holds the row lock and UpdateUserIfActiveStateMatches is conditional, so no concurrent state change lies between them",
	"mfa_reset_effect.go:ResetMFACredentialsInTx":                 "fixed:password_reset_required; both callers (mfa_reset.go approval, server/admin reset_mfa_logic.go) pass the row they locked in the same transaction after refusing a blocked target on it",
	"server/admin/recover_admin_logic.go:performRecoverAdminOpts": "locked:the offline recover-admin command locks the account row in its transaction and refuses a deliberately blocked state on the locked row before writing password_reset_required",
}

// plainSetAccountStateSkipDirs are the directory names the repository scan never
// enters: VCS and scratch state, JS dependencies, fixtures, redproof worktrees.
var plainSetAccountStateSkipDirs = []string{".git", ".scratch", "node_modules", "testdata", "web"}

// plainSetAccountStateSources lists every non-test .go file of the repository
// (absolute paths), minus plainSetAccountStateSkipDirs.
func plainSetAccountStateSources(t testing.TB, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (slices.Contains(plainSetAccountStateSkipDirs, d.Name()) || strings.HasPrefix(d.Name(), ".redproof-")) {
				return fs.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
			out = append(out, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// plainSetAccountStateSite is what the scan learns about one caller.
type plainSetAccountStateSite struct {
	Site        string // "file.go:Func"
	Locks       bool   // the body calls LockUserForUpdate
	ConstStates bool   // every plain SetAccountState call passes a constant Account* state
}

// plainSetAccountStateFindings is the guard's decision: every site classified
// with a class its facts support, every row still a site.
func plainSetAccountStateFindings(sites []plainSetAccountStateSite, registry map[string]string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range sites {
		seen[s.Site] = true
		class, ok := registry[s.Site]
		if !ok {
			out = append(out, s.Site+" calls the plain SetAccountState and is not in plainSetAccountStateCallers: if the state it writes "+
				"was decided from a user row read earlier, use SetAccountStateIfMatches with the state read and re-decide on a mismatch (D-1); "+
				"otherwise classify it \"locked:<why>\" (it calls LockUserForUpdate) or \"fixed:<why>\" (constant Account* state)")
			continue
		}
		kind, reason, _ := strings.Cut(class, ":")
		if strings.TrimSpace(reason) == "" {
			out = append(out, s.Site+" is classified with no reason")
		}
		switch kind {
		case "locked":
			if !s.Locks {
				out = append(out, s.Site+" is classified locked: but does not call LockUserForUpdate")
			}
		case "fixed":
			if !s.ConstStates {
				out = append(out, s.Site+" is classified fixed: but passes a non-constant state to SetAccountState")
			}
		default:
			out = append(out, s.Site+": unknown class "+class+" (locked: or fixed:)")
		}
	}
	for k := range registry {
		if !seen[k] {
			out = append(out, "plainSetAccountStateCallers lists "+k+", which no longer calls the plain SetAccountState (or was renamed): remove or re-key the row")
		}
	}
	slices.Sort(out)
	return out
}

// plainSetAccountStateSites scans files for functions that call a method named
// SetAccountState (any receiver).
func plainSetAccountStateSites(t testing.TB, files []string, rel func(string) string) []plainSetAccountStateSite {
	t.Helper()
	var out []plainSetAccountStateSite
	for _, path := range files {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if !bytes.Contains(src, []byte("SetAccountState(")) {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, src, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Name.Name == "SetAccountState" {
				continue
			}
			calls, locks, constStates := 0, false, true
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				switch sel.Sel.Name {
				case "LockUserForUpdate":
					locks = true
				case "SetAccountState":
					calls++
					if len(call.Args) < 3 || !isAccountStateConst(call.Args[2]) {
						constStates = false
					}
				}
				return true
			})
			if calls > 0 {
				out = append(out, plainSetAccountStateSite{Site: rel(path) + ":" + fd.Name.Name, Locks: locks, ConstStates: constStates})
			}
		}
	}
	return out
}

// isAccountStateConst: AccountX or pkg.AccountX (an identifier, not a field of
// a value read from storage such as user.AccountState).
func isAccountStateConst(e ast.Expr) bool {
	switch v := e.(type) {
	case *ast.Ident:
		return strings.HasPrefix(v.Name, "Account") && v.Name != "AccountState"
	case *ast.SelectorExpr:
		pkg, ok := v.X.(*ast.Ident)
		return ok && pkg.Name == "core" && strings.HasPrefix(v.Sel.Name, "Account")
	}
	return false
}

// TestPlainSetAccountState_EveryCallerIsClassified: every repository caller of
// the plain SetAccountState is in plainSetAccountStateCallers with a class its
// body supports, and every row is still a caller.
func TestPlainSetAccountState_EveryCallerIsClassified(t *testing.T) {
	g := guardrules.Rollout(t)
	files := plainSetAccountStateSources(t, srcpath.RepoRoot())
	// The repository walk must still see every core family file (ADR-121 R5).
	for _, f := range coreFamilySources(t) {
		if !slices.Contains(files, f) {
			t.Fatalf("the repository scan misses core family file %s: a skip rule is too wide", srcpath.CoreFamilyRel(f))
		}
	}
	sites := plainSetAccountStateSites(t, files, srcpath.CoreFamilyRel)
	if len(sites) == 0 {
		t.Fatal("found no plain SetAccountState caller in the repository (setAccountStateInTx is one): the scan is broken")
	}
	for _, f := range plainSetAccountStateFindings(sites, plainSetAccountStateCallers) {
		g.Errorf("%s", f)
	}
}

// TestPlainSetAccountState_Calibration: the decision accepts the classified
// shapes and rejects each way the invariant can break.
func TestPlainSetAccountState_Calibration(t *testing.T) {
	type in struct {
		sites []plainSetAccountStateSite
		reg   map[string]string
	}
	locked := plainSetAccountStateSite{Site: "fixture:Locked", Locks: true}
	fixed := plainSetAccountStateSite{Site: "fixture:Fixed", ConstStates: true}
	reg := map[string]string{"fixture:Locked": "locked:locks the row", "fixture:Fixed": "fixed:constant"}
	guardrules.Calibrate(t, func(i in) []string { return plainSetAccountStateFindings(i.sites, i.reg) },
		guardrules.Clean("classified locked and fixed callers", in{[]plainSetAccountStateSite{locked, fixed}, reg}),
		guardrules.Mutant("a new plain caller of a stale read (the C12 shape)", in{
			[]plainSetAccountStateSite{locked, fixed, {Site: "account.go:applyNewPassword"}}, reg,
		}, "account.go:applyNewPassword calls the plain SetAccountState and is not in"),
		guardrules.Mutant("locked: row whose lock was removed", in{
			[]plainSetAccountStateSite{{Site: "fixture:Locked"}, fixed}, reg,
		}, "does not call LockUserForUpdate"),
		guardrules.Mutant("fixed: row that now writes a state it read", in{
			[]plainSetAccountStateSite{locked, {Site: "fixture:Fixed"}}, reg,
		}, "passes a non-constant state"),
		guardrules.Mutant("stale row", in{[]plainSetAccountStateSite{locked}, reg}, "no longer calls the plain SetAccountState"),
		guardrules.Mutant("row with no reason", in{
			[]plainSetAccountStateSite{locked, fixed}, map[string]string{"fixture:Locked": "locked:", "fixture:Fixed": "fixed:constant"},
		}, "with no reason"),
	)
}

// TestPlainSetAccountState_ScanFixture: the scan finds the C12 shape (a state
// read from a row, written back plainly), sees a lock and a constant state, and
// skips the conditional form.
func TestPlainSetAccountState_ScanFixture(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"planted.go": `package core

func (c *KeyorixCore) Stale(ctx context.Context, u *models.User) error {
	return c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		return tx.SetAccountState(ctx, u.ID, clearRestrictionOnPasswordChange(u.AccountState), c.now())
	})
}

func (c *KeyorixCore) Locked(ctx context.Context, id uint, s string) error {
	return c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		if _, err := tx.LockUserForUpdate(ctx, id); err != nil {
			return err
		}
		return tx.SetAccountState(ctx, id, s, c.now())
	})
}

func Fixed(ctx context.Context, tx storage.Storage, id uint) error {
	return tx.SetAccountState(ctx, id, AccountPasswordResetRequired, time.Now())
}

func FixedOther(ctx context.Context, tx storage.Storage, id uint) error {
	return tx.SetAccountState(ctx, id, core.AccountPasswordResetRequired, time.Now())
}

func ReadField(ctx context.Context, tx storage.Storage, u *models.User) error {
	return tx.SetAccountState(ctx, u.ID, u.AccountState, time.Now())
}

func Conditional(ctx context.Context, tx storage.Storage, u *models.User) error {
	_, err := tx.SetAccountStateIfMatches(ctx, u.ID, u.AccountState, AccountActive, time.Now())
	return err
}
`})
	got := plainSetAccountStateSites(t, []string{root + "/planted.go"}, func(string) string { return "planted.go" })
	want := []plainSetAccountStateSite{
		{Site: "planted.go:Stale"},
		{Site: "planted.go:Locked", Locks: true},
		{Site: "planted.go:Fixed", ConstStates: true},
		{Site: "planted.go:FixedOther", ConstStates: true},
		{Site: "planted.go:ReadField"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("scan = %+v, want %+v", got, want)
	}
}

// TestPlainSetAccountState_RepositoryScanFixture: the repository scan finds a
// caller outside the core family (a new server/admin command) and reports it
// unclassified, never treats a forwarding SetAccountState method as a caller, and
// leaves out _test.go files and the skipped directories.
func TestPlainSetAccountState_RepositoryScanFixture(t *testing.T) {
	root := t.TempDir()
	caller := "package admin\n\nfunc unsuspend(ctx context.Context, tx storage.Storage, u *models.User) error {\n\treturn tx.SetAccountState(ctx, u.ID, u.AccountState, time.Now())\n}\n"
	writeTree(t, root, map[string]string{
		"server/admin/unsuspend.go":          caller,
		"server/admin/unsuspend_test.go":     caller,
		"testdata/planted.go":                caller,
		"web/node_modules/x/planted.go":      caller,
		"internal/faultstorage/forwarder.go": "package faultstorage\n\nfunc (w *W) SetAccountState(ctx context.Context, id uint, s string, at time.Time) error {\n\treturn w.real.SetAccountState(ctx, id, s, at)\n}\n",
	})
	rel := func(p string) string {
		r, err := filepath.Rel(root, p)
		if err != nil {
			t.Fatal(err)
		}
		return filepath.ToSlash(r)
	}
	sites := plainSetAccountStateSites(t, plainSetAccountStateSources(t, root), rel)
	want := []plainSetAccountStateSite{{Site: "server/admin/unsuspend.go:unsuspend"}}
	if !slices.Equal(sites, want) {
		t.Fatalf("scan = %+v, want %+v", sites, want)
	}
	got := plainSetAccountStateFindings(sites, map[string]string{})
	if len(got) != 1 || !strings.Contains(got[0], "server/admin/unsuspend.go:unsuspend calls the plain SetAccountState and is not in") {
		t.Fatalf("findings = %q, want the unclassified server/admin caller", got)
	}
}
