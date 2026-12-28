// stepup_grant_binds_session_guard_test.go — the class guard for
// INV-CORE-stepup-grant-needs-live-session (ADR-135 D3, FABLE-INFOSEC-RACE-1 D-4 (a),
// finding C5).
//
// The defect class: a step-up grant insert that does not re-check, in its own
// transaction, the session that presented the factor. A logout or force-logout that
// commits between the request's session check and the insert then leaves a grant
// behind; a grant is held per user, so a PAT of the user reads restricted secrets
// for the grant's window (a recovery-code step-up did this on main; the TOTP one was
// saved only by its session stamp).
//
// Rule: every call of CreateMFAStepUpGrant in the core family sits in a function
// literal (its transaction callback) that also calls bindStepUpGrantToSessionOn. A
// call outside every literal, or in a literal that never binds, fails. A method
// itself named CreateMFAStepUpGrant (a forwarding wrapper) is not a call site.
//
// WHAT IT DOES NOT SEE: calls by bare name only (`f(...)` or `x.f(...)`); a call
// through a func value is invisible. It proves both calls share a literal, not that
// the bind comes after the insert, nor that the literal is the one handed to
// WithTransaction; the red/green tests named in the invariant prove the effect.
package guards

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

const (
	stepUpGrantInsert = "CreateMFAStepUpGrant"
	stepUpGrantBind   = "bindStepUpGrantToSessionOn"
)

// stepUpGrantInsertViolations returns one finding per CreateMFAStepUpGrant call in
// files that is not in a function literal also calling bindStepUpGrantToSessionOn,
// and the number of call sites seen.
func stepUpGrantInsertViolations(t *testing.T, files []string) (out []string, sites int) {
	t.Helper()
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
			if !ok || fd.Body == nil || fd.Name.Name == stepUpGrantInsert {
				continue
			}
			// Innermost enclosing literal of each insert, and the literals that bind.
			binds := map[*ast.FuncLit]bool{}
			var stack []*ast.FuncLit
			type site struct {
				lit *ast.FuncLit
				pos token.Pos
			}
			var inserts []site
			var walk func(n ast.Node) bool
			walk = func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.FuncLit:
					stack = append(stack, x)
					ast.Inspect(x.Body, walk)
					stack = stack[:len(stack)-1]
					return false
				case *ast.CallExpr:
					var lit *ast.FuncLit
					if len(stack) > 0 {
						lit = stack[len(stack)-1]
					}
					switch purgeCalleeName(x.Fun) {
					case stepUpGrantInsert:
						inserts = append(inserts, site{lit, x.Pos()})
					case stepUpGrantBind:
						if lit != nil {
							binds[lit] = true
						}
					}
				}
				return true
			}
			ast.Inspect(fd.Body, walk)
			for _, s := range inserts {
				sites++
				at := filepath.Base(fset.Position(s.pos).Filename) + ":" + strconv.Itoa(fset.Position(s.pos).Line)
				switch {
				case s.lit == nil:
					out = append(out, fd.Name.Name+" ("+at+") inserts a step-up grant outside a transaction callback: insert it in WithTransaction and call "+stepUpGrantBind+" there (ADR-135 D3)")
				case !binds[s.lit]:
					out = append(out, fd.Name.Name+" ("+at+") inserts a step-up grant without "+stepUpGrantBind+" in the same transaction callback (ADR-135 D3: the grant needs the presenting session live)")
				}
			}
		}
	}
	sort.Strings(out)
	return out, sites
}

func TestStepUpGrantInserts_BindTheSessionInTheirTransaction(t *testing.T) {
	g := guardrules.Rollout(t)
	violations, sites := stepUpGrantInsertViolations(t, coreFamilySources(t))
	if sites == 0 {
		g.Errorf("no %s call found in the core family: the scan lost its subject", stepUpGrantInsert)
	}
	for _, v := range violations {
		g.Errorf("%s", v)
	}
	t.Logf("scanned: %d step-up grant insert(s), %d bind the presenting session in their transaction", sites, sites-len(violations))
}

// TestStepUpGrantInserts_GuardFiresOnPlantedViolations is the red half: a synthetic
// tree with a conforming insert, a bare insert outside any transaction, an insert
// whose transaction never binds, an insert whose bind sits in another literal, and
// a forwarding wrapper that must not count.
func TestStepUpGrantInserts_GuardFiresOnPlantedViolations(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"core/x.go": `package core
func (c *KeyorixCore) Good(ctx context.Context) error {
	return c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		if err := tx.CreateMFAStepUpGrant(ctx, g); err != nil {
			return err
		}
		return c.bindStepUpGrantToSessionOn(ctx, tx, tgt, 1, sid, "")
	})
}
func (c *KeyorixCore) Bare(ctx context.Context) error {
	return c.storage.CreateMFAStepUpGrant(ctx, g)
}
func (c *KeyorixCore) Unbound(ctx context.Context) error {
	return c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		return tx.CreateMFAStepUpGrant(ctx, g)
	})
}
func (c *KeyorixCore) BindElsewhere(ctx context.Context) error {
	besteffort.Run(ctx, "x", func() error {
		return c.storage.CreateMFAStepUpGrant(ctx, g)
	})
	return c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		return c.bindStepUpGrantToSessionOn(ctx, tx, tgt, 1, sid, "")
	})
}
func (w *Wrapper) CreateMFAStepUpGrant(ctx context.Context, g *models.MFAStepUpGrant) error {
	return w.inner.CreateMFAStepUpGrant(ctx, g)
}
`})
	got, sites := stepUpGrantInsertViolations(t, []string{filepath.Join(root, "core", "x.go")})
	if sites != 4 {
		t.Errorf("sites = %d, want 4 (the wrapper's forwarding call is not a site)", sites)
	}
	want := []string{
		"Bare (x.go:11) inserts a step-up grant outside a transaction callback",
		"BindElsewhere (x.go:20) inserts a step-up grant without " + stepUpGrantBind,
		"Unbound (x.go:15) inserts a step-up grant without " + stepUpGrantBind,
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
