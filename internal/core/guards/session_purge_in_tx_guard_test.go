// session_purge_in_tx_guard_test.go — the class guard for
// INV-CORE-password-change-ends-other-sessions-in-tx (R1.16, #4811 and
// PURGE-TX-NOV-1).
//
// The defect class: a security-relevant state change commits first and the
// session / step-up grant purge runs after it, on c.storage, with its failure
// only logged; the change is reported as successful while the old session or
// grant stays live. Two core helpers purge outside any transaction:
// deleteSessionsForUserAndEvict (sessions) and purgeStepUpGrants (grants). This
// guard keys on them:
//
//  1. Every call to either helper sits in a function listed in
//     postCommitPurgeAllowed with the reason a post-commit purge is acceptable
//     there. A new caller fails: purge in the change's transaction instead
//     (purgeSessionsAndStepUpGrantsInTx), or argue the row.
//  2. Every path the invariant lists (inTxPurgePaths) calls
//     purgeSessionsAndStepUpGrantsInTx from inside a function literal (its
//     transaction callback). A path that drops the call, or hoists it out of
//     every closure, fails.
//  3. A stale row (allowlisted caller that no longer calls, listed path that no
//     longer exists) fails, so neither list outlives the code.
//
// WHAT IT DOES NOT SEE: call forms recognised are `f(...)` and `x.f(...)` with f
// one of the names above, matched by bare name; a call through a func value, a
// method value or another package is invisible. Rule 2 only proves the call is
// inside SOME function literal, not that the literal is the one handed to
// WithTransaction (DisableMFA passes it on as a variable); the red/green tests
// named in the invariant prove the transaction. ChangePassword (applyNewPassword)
// and the setup consume delete on tx directly and are covered by their own tests,
// not by rule 2. Direct c.storage.DeleteSessionsForUserExcept /
// DeleteMFAStepUpGrantsFor calls are not scanned: their callers either run inside
// a transaction already or are revocations in their own right (RevokeUserSessions).
package guards

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// postCommitPurgeHelpers purge sessions or step-up grants on c.storage, after the
// caller's own change committed.
var postCommitPurgeHelpers = map[string]bool{
	"deleteSessionsForUserAndEvict": true,
	"purgeStepUpGrants":             true,
}

// postCommitPurgeAllowed: helper + enclosing function -> why a post-commit purge
// is acceptable there.
var postCommitPurgeAllowed = map[string]string{
	"deleteSessionsForUserAndEvict@EndSetupSessionIfComplete": "ends the setup session once both setup steps are done; no state change rides on it, and a survivor is setup-only, refused on every endpoint",
	"purgeStepUpGrants@setAccountStateUnsettled":              "login-blocking states: a surviving grant is refused at use (userStillActiveForGrant); sessions/PATs are swept in the transaction (INV-CORE-account-state-revocation-errors-reported)",
	// The three below leave the account deleted, suspended or already deactivated, so
	// a surviving grant is refused at use the same way. Not yet moved into their
	// transactions: listed as Not covered in the invariant (follow-up).
	"purgeStepUpGrants@DeleteUser":                           "the account is soft-deleted in the transaction; a surviving grant is refused at use (userStillActiveForGrant)",
	"purgeStepUpGrants@MigrateUserToMachine":                 "the account is suspended in the transaction; a surviving grant is refused at use (userStillActiveForGrant)",
	"purgeStepUpGrants@RevokeUserCredentialsForDeactivation": "runs after a deactivation committed elsewhere and has no transaction of its own; a surviving grant is refused at use",
}

// inTxPurgePaths must purge with purgeSessionsAndStepUpGrantsInTx inside their
// transaction callback (INV-CORE-password-change-ends-other-sessions-in-tx).
var inTxPurgePaths = []string{
	"ActivateMFA",
	"DisableMFA",
	"FinishWebAuthnRegistration",
	"DeleteWebAuthnCredential",
	"UpdateSCIMUser",
}

const inTxPurgeHelper = "purgeSessionsAndStepUpGrantsInTx"

// purgeScan is what one pass over the sources found.
type purgeScan struct {
	postCommit map[string][]string // "helper@func" -> positions
	inTx       map[string]bool     // func -> calls inTxPurgeHelper inside a func literal
	declared   map[string]bool     // every top-level function/method name
}

func scanSessionPurges(t *testing.T, files []string) purgeScan {
	t.Helper()
	s := purgeScan{postCommit: map[string][]string{}, inTx: map[string]bool{}, declared: map[string]bool{}}
	fset := token.NewFileSet()
	for _, path := range files {
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			name := fd.Name.Name
			s.declared[name] = true
			var walk func(n ast.Node, inLit bool)
			walk = func(n ast.Node, inLit bool) {
				ast.Inspect(n, func(m ast.Node) bool {
					switch m := m.(type) {
					case *ast.FuncLit:
						if m != n {
							walk(m.Body, true)
							return false
						}
					case *ast.CallExpr:
						callee := purgeCalleeName(m.Fun)
						if postCommitPurgeHelpers[callee] && name != callee {
							key := callee + "@" + name
							s.postCommit[key] = append(s.postCommit[key], fset.Position(m.Pos()).String())
						}
						if callee == inTxPurgeHelper && inLit {
							s.inTx[name] = true
						}
					}
					return true
				})
			}
			walk(fd.Body, false)
		}
	}
	return s
}

func purgeCalleeName(fun ast.Expr) string {
	switch f := fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

// sessionPurgeViolations applies rules 1-3 to a scan.
func sessionPurgeViolations(s purgeScan, allowed map[string]string, paths []string) []string {
	var out []string
	for key, at := range s.postCommit {
		if _, ok := allowed[key]; !ok {
			out = append(out, "post-commit purge "+key+" at "+at[0]+": purge in the change's own transaction (purgeSessionsAndStepUpGrantsInTx) or add a postCommitPurgeAllowed row with the reason")
		}
	}
	for key := range allowed {
		if _, ok := s.postCommit[key]; !ok {
			out = append(out, "stale postCommitPurgeAllowed row "+key+": that call no longer exists, delete the row")
		}
	}
	for _, fn := range paths {
		switch {
		case !s.declared[fn]:
			out = append(out, "inTxPurgePaths names "+fn+", which is no longer declared: update the list and the invariant")
		case !s.inTx[fn]:
			out = append(out, fn+" no longer calls "+inTxPurgeHelper+" inside its transaction callback (R1.16: the purge must commit with the change)")
		}
	}
	sort.Strings(out)
	return out
}

func TestSessionPurge_SecurityStateChangesPurgeInTheirTransaction(t *testing.T) {
	g := guardrules.Rollout(t)
	s := scanSessionPurges(t, coreFamilySources(t))
	for _, v := range sessionPurgeViolations(s, postCommitPurgeAllowed, inTxPurgePaths) {
		g.Errorf("%s", v)
	}
	t.Logf("scanned: %d post-commit purge call site(s), %d in-transaction purge path(s)", len(s.postCommit), len(s.inTx))
}

// TestSessionPurge_GuardFiresOnPlantedViolations is the red half: a synthetic tree
// with a new post-commit purge caller and a listed path whose purge was hoisted
// out of its transaction callback.
func TestSessionPurge_GuardFiresOnPlantedViolations(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"core/x.go": `package core
func (c *KeyorixCore) Good(ctx context.Context) error {
	return c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		_, err := purgeSessionsAndStepUpGrantsInTx(ctx, tx, 1, 0)
		return err
	})
}
func (c *KeyorixCore) Hoisted(ctx context.Context) error {
	_, err := purgeSessionsAndStepUpGrantsInTx(ctx, c.storage, 1, 0)
	return err
}
func (c *KeyorixCore) NewPostCommit(ctx context.Context) {
	_ = c.deleteSessionsForUserAndEvict(ctx, 1, 0, "")
	purgeStepUpGrants(ctx, c.storage, 1)
}
`})
	s := scanSessionPurges(t, []string{filepath.Join(root, "core", "x.go")})
	got := sessionPurgeViolations(s, map[string]string{"purgeStepUpGrants@Gone": "x"}, []string{"Good", "Hoisted", "Missing"})
	want := []string{
		"Hoisted no longer calls " + inTxPurgeHelper,
		"inTxPurgePaths names Missing",
		"post-commit purge deleteSessionsForUserAndEvict@NewPostCommit",
		"post-commit purge purgeStepUpGrants@NewPostCommit",
		"stale postCommitPurgeAllowed row purgeStepUpGrants@Gone",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d violations, want %d:\n%v", len(got), len(want), got)
	}
	for i, w := range want {
		if len(got[i]) < len(w) || got[i][:len(w)] != w {
			t.Errorf("violation %d = %q, want prefix %q", i, got[i], w)
		}
	}
	if !s.inTx["Good"] {
		t.Error("the in-transaction purge of Good was not seen (green case)")
	}
}
