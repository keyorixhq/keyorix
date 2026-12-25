package admin

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRestartChain_NoOnlineRoute_CoversEveryEntry derives the entry points
// from the sources instead of trusting the list: every exported function of
// the core's restart file and of the store writer (a top-level function or a
// method of the core or the store, not of an error type) must match the regex
// TestRestartChain_NoOnlineRoute scans for, read from that test's source. A
// new exported entry point added without the regex fails here.
func TestRestartChain_NoOnlineRoute_CoversEveryEntry(t *testing.T) {
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()

	scan, err := parser.ParseFile(fset, "audit_restart_chain_test.go", nil, 0)
	require.NoError(t, err)
	var entry *regexp.Regexp
	ast.Inspect(scan, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "TestRestartChain_NoOnlineRoute" {
			return true
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || entry != nil {
				return entry == nil
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "MustCompile" || len(call.Args) != 1 {
				return true
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			require.True(t, ok, "the entry regex is a literal")
			s, err := strconv.Unquote(lit.Value)
			require.NoError(t, err)
			entry = regexp.MustCompile(s)
			return false
		})
		return false
	})
	require.NotNil(t, entry, "TestRestartChain_NoOnlineRoute's entry regex not found")

	var names []string
	for _, f := range []string{"internal/core/audit_seal_restart_apply.go", "internal/storage/store/local_audit_segment_restart.go"} {
		file, err := parser.ParseFile(fset, filepath.Join(root, filepath.FromSlash(f)), nil, 0)
		require.NoError(t, err)
		for _, d := range file.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.IsExported() && restartEntryReceiver(fn) {
				names = append(names, fn.Name.Name)
			}
		}
	}
	require.GreaterOrEqual(t, len(names), 4, "the restart files declare their entry points")
	for _, n := range names {
		assert.True(t, entry.MatchString(n), "exported restart entry point %s is not in TestRestartChain_NoOnlineRoute's regex %s", n, entry)
	}
}

// restartEntryReceiver: fn is a top-level function or a method of the core or
// the local store.
func restartEntryReceiver(fn *ast.FuncDecl) bool {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return true
	}
	typ := fn.Recv.List[0].Type
	if star, ok := typ.(*ast.StarExpr); ok {
		typ = star.X
	}
	id, ok := typ.(*ast.Ident)
	return ok && (id.Name == "KeyorixCore" || id.Name == "LocalStorage")
}
