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
//  1. Every call to either helper carries a site marker on the line directly
//     above it, `// post-commit-purge: <why a post-commit purge is acceptable
//     here>` (a marker, not a shared list, so two PRs never edit the same line;
//     single_file_allowlist_guard_test.go). A new unmarked caller fails: purge in
//     the change's transaction instead (purgeSessionsAndStepUpGrantsInTx), or
//     argue the marker.
//  2. Every path the invariant lists (inTxPurgePaths) calls
//     purgeSessionsAndStepUpGrantsInTx from inside a function literal (its
//     transaction callback). A path that drops the call, or hoists it out of
//     every closure, fails, and so does a listed path that no longer exists.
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
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// postCommitPurgeHelpers purge sessions or step-up grants on c.storage, after the
// caller's own change committed.
var postCommitPurgeHelpers = map[string]bool{
	"deleteSessionsForUserAndEvict": true,
	"purgeStepUpGrants":             true,
}

// postCommitPurgeMarker introduces the reason on the line above an accepted
// post-commit purge.
const postCommitPurgeMarker = "// post-commit-purge:"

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

// reEnableSweepPaths are the re-enable paths (Andrei 2026-11-28, ask
// purge-tx-deactivation-leftover-on-reactivate): each must call reEnableSweepHelper
// inside a function literal or in a function that is handed the transaction (a
// `tx storage.Storage` parameter): ReactivateUser reaches it through
// setAccountStateInTx, SCIM active=true through scimUpdateUserTx.
var reEnableSweepPaths = []string{
	"setAccountStateInTx",
	"UpdateUser",
	"scimUpdateUserTx",
	"RestoreUser",
}

const reEnableSweepHelper = "sweepCredentialsOnReactivateInTx"

// purgeScan is what one pass over the sources found.
type purgeScan struct {
	unmarked map[string][]string // "helper@func" -> positions of calls without a marker
	inTx     map[string]bool     // func -> calls inTxPurgeHelper inside a func literal
	inTxSwp  map[string]bool     // func -> calls reEnableSweepHelper in a transaction
	declared map[string]bool     // every top-level function/method name
}

func scanSessionPurges(t *testing.T, files []string) purgeScan {
	t.Helper()
	s := purgeScan{unmarked: map[string][]string{}, inTx: map[string]bool{}, inTxSwp: map[string]bool{}, declared: map[string]bool{}}
	fset := token.NewFileSet()
	for _, path := range files {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		lines := strings.Split(string(src), "\n")
		f, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution|parser.ParseComments)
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
			txParam := hasTxParam(fd)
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
							pos := fset.Position(m.Pos())
							if !hasPostCommitPurgeMarker(lines, pos.Line) {
								key := callee + "@" + name
								s.unmarked[key] = append(s.unmarked[key], pos.String())
							}
						}
						if callee == inTxPurgeHelper && inLit {
							s.inTx[name] = true
						}
						if callee == reEnableSweepHelper && (inLit || txParam) {
							s.inTxSwp[name] = true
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

// hasPostCommitPurgeMarker reports whether the line above line (1-based) is a
// marker with a non-empty reason.
func hasPostCommitPurgeMarker(lines []string, line int) bool {
	if line < 2 || line-2 >= len(lines) {
		return false
	}
	prev := strings.TrimSpace(lines[line-2])
	return strings.HasPrefix(prev, postCommitPurgeMarker) && strings.TrimSpace(strings.TrimPrefix(prev, postCommitPurgeMarker)) != ""
}

// hasTxParam reports whether fd takes a `tx storage.Storage` parameter.
func hasTxParam(fd *ast.FuncDecl) bool {
	for _, f := range fd.Type.Params.List {
		sel, ok := f.Type.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Storage" {
			continue
		}
		for _, n := range f.Names {
			if n.Name == "tx" {
				return true
			}
		}
	}
	return false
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

// sessionPurgeViolations applies rules 1 and 2 to a scan.
func sessionPurgeViolations(s purgeScan, paths, sweepPaths []string) []string {
	var out []string
	for key, at := range s.unmarked {
		out = append(out, "post-commit purge "+key+" at "+at[0]+": purge in the change's own transaction (purgeSessionsAndStepUpGrantsInTx), or put `"+postCommitPurgeMarker+" <reason>` on the line above the call")
	}
	for _, fn := range paths {
		switch {
		case !s.declared[fn]:
			out = append(out, "inTxPurgePaths names "+fn+", which is no longer declared: update the list and the invariant")
		case !s.inTx[fn]:
			out = append(out, fn+" no longer calls "+inTxPurgeHelper+" inside its transaction callback (R1.16: the purge must commit with the change)")
		}
	}
	for _, fn := range sweepPaths {
		switch {
		case !s.declared[fn]:
			out = append(out, "reEnableSweepPaths names "+fn+", which is no longer declared: update the list and the invariant")
		case !s.inTxSwp[fn]:
			out = append(out, fn+" no longer calls "+reEnableSweepHelper+" in its transaction (a re-enable must end what the blocked account still holds)")
		}
	}
	sort.Strings(out)
	return out
}

func TestSessionPurge_SecurityStateChangesPurgeInTheirTransaction(t *testing.T) {
	g := guardrules.Rollout(t)
	s := scanSessionPurges(t, coreFamilySources(t))
	for _, v := range sessionPurgeViolations(s, inTxPurgePaths, reEnableSweepPaths) {
		g.Errorf("%s", v)
	}
	t.Logf("scanned: %d unmarked post-commit purge caller(s), %d in-transaction purge path(s)", len(s.unmarked), len(s.inTx))
}

// TestSessionPurge_GuardFiresOnPlantedViolations is the red half: a synthetic tree
// with unmarked post-commit purge callers, a marked one, and a listed path whose
// purge was hoisted out of its transaction callback.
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
	// post-commit-purge:
	purgeStepUpGrants(ctx, c.storage, 1)
}
func (c *KeyorixCore) SweepInTx(ctx context.Context, tx storage.Storage) error {
	_, err := sweepCredentialsOnReactivateInTx(ctx, tx, 1)
	return err
}
func (c *KeyorixCore) SweepOutside(ctx context.Context) error {
	_, err := sweepCredentialsOnReactivateInTx(ctx, c.storage, 1)
	return err
}
func (c *KeyorixCore) Argued(ctx context.Context) {
	// post-commit-purge: the account is already blocked
	purgeStepUpGrants(ctx, c.storage, 1)
}
`})
	s := scanSessionPurges(t, []string{filepath.Join(root, "core", "x.go")})
	got := sessionPurgeViolations(s, []string{"Good", "Hoisted", "Missing"}, []string{"SweepInTx", "SweepOutside"})
	want := []string{
		"Hoisted no longer calls " + inTxPurgeHelper,
		"SweepOutside no longer calls " + reEnableSweepHelper,
		"inTxPurgePaths names Missing",
		"post-commit purge deleteSessionsForUserAndEvict@NewPostCommit",
		"post-commit purge purgeStepUpGrants@NewPostCommit", // a marker without a reason does not count
	}
	if len(got) != len(want) {
		t.Fatalf("got %d violations, want %d:\n%v", len(got), len(want), got)
	}
	for i, w := range want {
		if !strings.HasPrefix(got[i], w) {
			t.Errorf("violation %d = %q, want prefix %q", i, got[i], w)
		}
	}
	if !s.inTx["Good"] || !s.inTxSwp["SweepInTx"] {
		t.Error("an in-transaction purge or sweep was not seen (green cases)")
	}
}
