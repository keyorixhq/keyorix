// logout_ends_stepup_grants_guard_test.go — the class guard for
// INV-CORE-logout-ends-stepup-grants-in-tx (ADR-135 D3).
//
// The defect class: a self-service path that ends a session deletes only the
// session row and leaves the user's MFA step-up grants live. A grant is held per
// user, so for up to its window a PAT or another session of the user still reads
// restricted secrets without a factor, after the user believed they signed out.
//
// Rule: every path in logoutPaths calls logoutEndHelper (which deletes the session
// and every grant of the user) from inside a function literal, its transaction
// callback. A path that drops the call, deletes the session some other way, or
// hoists the call out of every closure fails, and so does a listed path that no
// longer exists.
//
// WHAT IT DOES NOT SEE: it matches calls by bare name (`f(...)` or `x.f(...)`); a
// call through a func value is invisible. It proves the call is inside SOME
// function literal, not that the literal is the one handed to WithTransaction;
// the red/green tests named in the invariant prove the transaction and the effect.
// Admin revoke (RevokeUserSessions) is not listed: ADR-135 leaves it undecided.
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

// logoutPaths end the caller's own session and must end the step-up grants with it.
var logoutPaths = []string{
	"Logout",
	"RevokeOwnSession",
}

const logoutEndHelper = "endSessionAndStepUpGrantsInTx"

// scanLogoutPaths returns every declared top-level function name and the set of
// functions that call logoutEndHelper inside a function literal.
func scanLogoutPaths(t *testing.T, files []string) (declared, inTx map[string]bool) {
	t.Helper()
	declared, inTx = map[string]bool{}, map[string]bool{}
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
					if call, ok := m.(*ast.CallExpr); ok && purgeCalleeName(call.Fun) == logoutEndHelper {
						inTx[name] = true
					}
					return true
				})
				return false
			})
		}
	}
	return declared, inTx
}

func logoutPathViolations(declared, inTx map[string]bool, paths []string) []string {
	var out []string
	for _, fn := range paths {
		switch {
		case !declared[fn]:
			out = append(out, "logoutPaths names "+fn+", which is no longer declared: update the list and the invariant")
		case !inTx[fn]:
			out = append(out, fn+" no longer calls "+logoutEndHelper+" inside its transaction callback (ADR-135 D3: the step-up grants end with the session, in one transaction)")
		}
	}
	sort.Strings(out)
	return out
}

func TestLogoutPaths_EndStepUpGrantsInTheirTransaction(t *testing.T) {
	g := guardrules.Rollout(t)
	declared, inTx := scanLogoutPaths(t, coreFamilySources(t))
	for _, v := range logoutPathViolations(declared, inTx, logoutPaths) {
		g.Errorf("%s", v)
	}
	t.Logf("scanned: %d of %d logout path(s) end the step-up grants in their transaction", len(inTx), len(logoutPaths))
}

// TestLogoutPaths_GuardFiresOnPlantedViolations is the red half: a synthetic tree
// with a conforming path, one whose helper call was hoisted out of the transaction,
// one that deletes only the session, and a listed path that does not exist.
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
`})
	declared, inTx := scanLogoutPaths(t, []string{filepath.Join(root, "core", "x.go")})
	got := logoutPathViolations(declared, inTx, []string{"Good", "Hoisted", "SessionOnly", "Missing"})
	want := []string{
		"Hoisted no longer calls " + logoutEndHelper,
		"SessionOnly no longer calls " + logoutEndHelper,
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
