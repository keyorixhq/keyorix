package auditverify_test

// AUDIT-VERIFY-GAPS-1 (L-3): the RESTARTED verdict scenarios of restart_test.go
// and restart_plan_test.go run on SQLite as well as Postgres. Their fixture is
// newRestartChain over a depEnv, and a depEnv only comes from onBothBackends,
// whose "sqlite" subtest needs no database server (the "postgres" subtest skips
// without KEYORIX_TEST_PG_DSN). Nothing in the restart fixture is Postgres-only:
// genesis() branches on the dialect only to move the Postgres sequence past an
// explicit id, a no-op on SQLite. So there is no reason to exclude SQLite, and
// this guard keeps it that way: a test that builds a restartChain must run it
// through onBothBackends, so a future test cannot quietly become Postgres-only
// (or run on a single hand-built backend) and leave the verdict untested where
// CI has no Postgres.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRestartScenarios_RunOnSQLite(t *testing.T) {
	checked := 0
	for _, file := range []string{"restart_test.go", "restart_plan_test.go"} {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, file, nil, 0)
		require.NoError(t, err)
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "Test") || fn.Body == nil {
				continue
			}
			var builds, both bool
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if c, ok := n.(*ast.CallExpr); ok {
					if id, ok := c.Fun.(*ast.Ident); ok {
						switch id.Name {
						case "newRestartChain", "modifiedChain":
							builds = true
						case "onBothBackends":
							both = true
						}
					}
				}
				return true
			})
			if !builds {
				continue
			}
			checked++
			require.True(t, both, "%s (%s) builds a restart chain without onBothBackends: it would not run on SQLite", fn.Name.Name, file)
		}
	}
	require.GreaterOrEqual(t, checked, 20, "the scan found too few restart scenarios: the guard is vacuous")
}
