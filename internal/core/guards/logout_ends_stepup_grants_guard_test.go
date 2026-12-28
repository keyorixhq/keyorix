// logout_ends_stepup_grants_guard_test.go — the class guard for
// INV-CORE-logout-ends-stepup-grants-in-tx (ADR-135 D3).
//
// The defect class: a path that ends a session deletes only the session row and
// leaves the user's MFA step-up grants live. A grant is held per user, so for up to
// its window a PAT or another session of the user still reads restricted secrets
// without a factor, after the user believed they signed out, or after an admin
// force-logout (FABLE-INFOSEC-RACE-1 D-4 (a), gap G-4).
//
// Rule: every path in logoutPaths calls its helper (which deletes the session(s)
// and every grant of the user) from inside a function literal, its transaction
// callback. A path that drops the call, deletes the sessions some other way, or
// hoists the call out of every closure fails, and so does a listed path that no
// longer exists.
//
// WHAT IT DOES NOT SEE: it matches calls by bare name (`f(...)` or `x.f(...)`); a
// call through a func value is invisible. It proves the call is inside SOME
// function literal, not that the literal is the one handed to WithTransaction;
// the red/green tests named in the invariant prove the transaction and the effect.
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

// logoutPaths end sessions and must end the step-up grants with them, each through
// the named helper: a logout and an own revoke end one session, the admin
// force-logout every session of the user.
var logoutPaths = map[string]string{
	"Logout":             "endSessionAndStepUpGrantsInTx",
	"RevokeOwnSession":   "endSessionAndStepUpGrantsInTx",
	"RevokeUserSessions": "endAllSessionsAndStepUpGrantsInTx",
}

// scanLogoutPaths returns every declared top-level function name and, per
// function, the callees it calls inside a function literal.
func scanLogoutPaths(t *testing.T, files []string) (declared map[string]bool, inTx map[string]map[string]bool) {
	t.Helper()
	declared, inTx = map[string]bool{}, map[string]map[string]bool{}
	fset := token.NewFileSet()
	for _, path := range files {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		f, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			name := fd.Name.Name
			declared[name] = true
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				lit, ok := n.(*ast.FuncLit)
				if !ok {
					return true
				}
				ast.Inspect(lit.Body, func(m ast.Node) bool {
					if call, ok := m.(*ast.CallExpr); ok {
						if inTx[name] == nil {
							inTx[name] = map[string]bool{}
						}
						inTx[name][purgeCalleeName(call.Fun)] = true
					}
					return true
				})
				return false
			})
		}
	}
	return declared, inTx
}

func logoutPathViolations(declared map[string]bool, inTx map[string]map[string]bool, paths map[string]string) []string {
	var out []string
	for fn, helper := range paths {
		switch {
		case !declared[fn]:
			out = append(out, "logoutPaths names "+fn+", which is no longer declared: update the list and the invariant")
		case !inTx[fn][helper]:
			out = append(out, fn+" no longer calls "+helper+" inside its transaction callback (ADR-135 D3: the step-up grants end with the session, in one transaction)")
		}
	}
	sort.Strings(out)
	return out
}

func TestLogoutPaths_EndStepUpGrantsInTheirTransaction(t *testing.T) {
	g := guardrules.Rollout(t)
	declared, inTx := scanLogoutPaths(t, coreFamilySources(t))
	violations := logoutPathViolations(declared, inTx, logoutPaths)
	for _, v := range violations {
		g.Errorf("%s", v)
	}
	t.Logf("scanned: %d of %d logout path(s) end the step-up grants in their transaction", len(logoutPaths)-len(violations), len(logoutPaths))
}

// TestLogoutPaths_GuardFiresOnPlantedViolations is the red half: a synthetic tree
// with conforming paths, one whose helper call was hoisted out of the transaction,
// one that deletes only the session, a force-logout that deletes only the sessions,
// one that calls the single-session helper where the all-sessions one is required,
// and a listed path that does not exist.
func TestLogoutPaths_GuardFiresOnPlantedViolations(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"core/x.go": `package core
func (c *KeyorixCore) Good(ctx context.Context) error {
	return c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		return endSessionAndStepUpGrantsInTx(ctx, tx, 1, 2)
	})
}
func (c *KeyorixCore) Hoisted(ctx context.Context) error {
	return endSessionAndStepUpGrantsInTx(ctx, c.storage, 1, 2)
}
func (c *KeyorixCore) SessionOnly(ctx context.Context) error {
	return c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		return tx.DeleteSession(ctx, 2)
	})
}
func (c *KeyorixCore) GoodAll(ctx context.Context) error {
	return c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		return endAllSessionsAndStepUpGrantsInTx(ctx, tx, 1)
	})
}
func (c *KeyorixCore) SessionsOnly(ctx context.Context) error {
	return c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		return tx.DeleteSessionsForUserExcept(ctx, 1, 0)
	})
}
func (c *KeyorixCore) WrongHelper(ctx context.Context) error {
	return c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		return endSessionAndStepUpGrantsInTx(ctx, tx, 1, 2)
	})
}
`})
	const one, all = "endSessionAndStepUpGrantsInTx", "endAllSessionsAndStepUpGrantsInTx"
	declared, inTx := scanLogoutPaths(t, []string{filepath.Join(root, "core", "x.go")})
	got := logoutPathViolations(declared, inTx, map[string]string{
		"Good": one, "Hoisted": one, "SessionOnly": one, "Missing": one,
		"GoodAll": all, "SessionsOnly": all, "WrongHelper": all,
	})
	want := []string{
		"Hoisted no longer calls " + one,
		"SessionOnly no longer calls " + one,
		"SessionsOnly no longer calls " + all,
		"WrongHelper no longer calls " + all,
		"logoutPaths names Missing",
	}
	if len(got) != len(want) {
		t.Fatalf("violations = %q, want %d matching %q", got, len(want), want)
	}
	for i, w := range want {
		if !strings.HasPrefix(got[i], w) {
			t.Errorf("violation %d = %q, want prefix %q", i, got[i], w)
		}
	}
}
