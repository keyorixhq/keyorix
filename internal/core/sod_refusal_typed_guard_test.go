package core

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// sodRefusalPhrase is in the text of every refusal by a separation-of-duties policy. HTTP and
// gRPC answer such a refusal by errors.Is(err, ErrPermissionDenied); the text is not a contract.
const sodRefusalPhrase = "separation-of-duties violation"

// untypedSoDRefusalLiterals returns the position of every string literal containing sodRefusalPhrase
// that is not inside a wrapSoDPermissionDenied call (the helper that makes the error match
// ErrSoDPermissionDenied and ErrPermissionDenied). A bare fmt.Errorf or errors.New with that
// text would be a policy refusal that every transport answers as an internal fault.
func untypedSoDRefusalLiterals(fset *token.FileSet, file *ast.File) []string {
	var (
		stack []ast.Node
		bad   []string
	)
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING || !strings.Contains(lit.Value, sodRefusalPhrase) {
			return true
		}
		for _, anc := range stack {
			if c, ok := anc.(*ast.CallExpr); ok {
				if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "wrapSoDPermissionDenied" {
					return true
				}
			}
		}
		bad = append(bad, fset.Position(lit.Pos()).String())
		return true
	})
	return bad
}

// TestEverySoDRefusalIsTyped is the class guard for REVIEW-6303-DEEP-1 MEDIUM-1: a refusal worded
// "... separation-of-duties violation ..." must be built inside wrapSoDPermissionDenied. It walks
// every core-family file, so it reports through guardrules.Rollout
// (docs/guard-rollout-contract.md rule 2). It checks literals only: a refusal worded without the
// phrase is not seen.
func TestEverySoDRefusalIsTyped(t *testing.T) {
	g := guardrules.Rollout(t)
	files, err := srcpath.CoreFamilyGoFiles()
	require.NoError(g, err)
	fset := token.NewFileSet()
	var bad []string
	for _, f := range files {
		file, err := parser.ParseFile(fset, f, nil, 0)
		require.NoError(g, err)
		bad = append(bad, untypedSoDRefusalLiterals(fset, file)...)
	}
	require.Empty(g, bad, "separation-of-duties refusals not built inside wrapSoDPermissionDenied")
}

// The scan fires on an untyped refusal and spares the typed one.
func TestSoDRefusalScanCalibration(t *testing.T) {
	const src = `package core
import ("errors"; "fmt")
func untypedErrorf() error { return fmt.Errorf("cannot x: a separation-of-duties violation with %q", "p") }
func untypedNew() error    { return errors.New("separation-of-duties violation") }
func typed() error         { return wrapSoDPermissionDenied(fmt.Errorf("cannot x: a separation-of-duties violation with %q", "p")) }
func unrelated() error     { return fmt.Errorf("cannot x: policy name is empty") }
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "calibration", src, 0)
	require.NoError(t, err)
	bad := untypedSoDRefusalLiterals(fset, file)
	require.Len(t, bad, 2, "only the fmt.Errorf and errors.New spellings are untyped: %v", bad)
	require.Contains(t, bad[0], ":3:")
	require.Contains(t, bad[1], ":4:")
}
