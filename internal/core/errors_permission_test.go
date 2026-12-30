package core

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

func TestErrPermissionDenied_SpecificSentinelsMatchIt(t *testing.T) {
	specific := []error{
		ErrSoDPermissionDenied, ErrRiskExceptionPermissionDenied, ErrMachinePrivilegeCeilingDenied,
		ErrShareActionNotElevated, ErrShareNotOwner, ErrShareOwnerNotMember, ErrShareRecipientNotMember,
		ErrShareGroupNotInProject, ErrOwnedShareListDenied, ErrShareRecipientSearchDenied,
		ErrBreakGlassListForbidden, ErrAccessOutsideSchedule, ErrConnectRefNotPermitted,
	}
	for i, s := range specific {
		require.ErrorIs(t, fmt.Errorf("outer: %w", s), ErrPermissionDenied, "%v", s)
		for j, other := range specific {
			if i != j {
				require.NotErrorIs(t, s, other, "%v must stay distinguishable from %v", s, other)
			}
		}
	}
	// The classified wrappers keep matching their own kind and gain the generic one.
	sod := wrapSoDPermissionDenied(errors.New("x"))
	require.ErrorIs(t, sod, ErrSoDPermissionDenied)
	require.ErrorIs(t, sod, ErrPermissionDenied)
	require.NotErrorIs(t, sod, ErrSoDValidation)
	// CORE-AUTHZ-LOWS-1: the preventive SoD gate's refusal (grant, assign, join) is the same
	// refusal, with its policy text unchanged.
	blocked := sodBlockedErr(&models.SoDPolicy{Name: "p", PermissionA: "a.x", PermissionB: "b.y"}, "grant this role")
	require.ErrorIs(t, blocked, ErrSoDPermissionDenied)
	require.ErrorIs(t, blocked, ErrPermissionDenied)
	require.NotErrorIs(t, blocked, ErrSoDValidation)
	require.Equal(t, `cannot grant this role: it would create a separation-of-duties violation with policy "p" (a.x + b.y)`, blocked.Error())
	risk := wrapRiskExceptionPermissionDenied(errors.New("x"))
	require.ErrorIs(t, risk, ErrRiskExceptionPermissionDenied)
	require.ErrorIs(t, risk, ErrPermissionDenied)

	// The refusal text is unchanged by the typing, and the forms the callers build
	// (a wrapped cause, a ref spliced into the text, the unenforceable-schedule
	// refusal) keep matching both their own sentinel and the generic one.
	require.Equal(t, "break-glass: listing not permitted", ErrBreakGlassListForbidden.Error())
	require.Equal(t, "secret access is not permitted outside the configured time window", ErrAccessOutsideSchedule.Error())
	require.Equal(t, "is not permitted for your roles on connector", ErrConnectRefNotPermitted.Error())
	for _, tc := range []struct{ err, kind error }{
		{fmt.Errorf("%w: %w", ErrBreakGlassListForbidden, errors.New("cause")), ErrBreakGlassListForbidden},
		{fmt.Errorf("ref %q %w %q", "a/b", ErrConnectRefNotPermitted, "vault"), ErrConnectRefNotPermitted},
		{ErrScheduleUnenforceable, ErrAccessOutsideSchedule},
	} {
		require.ErrorIs(t, tc.err, tc.kind, "%v", tc.err)
		require.ErrorIs(t, tc.err, ErrPermissionDenied, "%v", tc.err)
	}
}

func TestPermissionDeniedf_TextUnchangedAndOnlyRefusalsMatch(t *testing.T) {
	err := permissionDeniedf("%s: %s", "Доступ запрещён", "insufficient permissions")
	require.Equal(t, "Доступ запрещён: insufficient permissions", err.Error())
	require.ErrorIs(t, fmt.Errorf("outer: %w", err), ErrPermissionDenied)

	// An OS error that merely says "permission denied" is not an authorization refusal.
	osErr := fmt.Errorf("open /etc/x: %w", os.ErrPermission)
	require.Contains(t, osErr.Error(), "permission denied")
	require.NotErrorIs(t, osErr, ErrPermissionDenied)
	require.NotErrorIs(t, errors.New("permission denied"), ErrPermissionDenied)
	require.NoError(t, markPermissionDenied(nil))
}

func TestBreakGlassPermissionRefusalsMatchErrPermissionDenied(t *testing.T) {
	for _, kind := range []error{ErrBreakGlassDisabled, ErrBreakGlassNotProjectMember} {
		err := refuseBreakGlass("x", kind, ErrPermissionDenied)
		require.ErrorIs(t, err, kind)
		require.ErrorIs(t, err, ErrPermissionDenied)
	}
}

// TestEveryErrorPermissionDeniedRefusalIsTyped: a core refusal built from the
// i18n "ErrorPermissionDenied" text must be built through a helper that makes it
// match ErrPermissionDenied, so no handler needs to match the (translated) text.
// It walks every core-family file, so it reports through guardrules.Rollout:
// report-only on pull requests while docs/guard-rollout.d has its row
// (docs/guard-rollout-contract.md rule 2).
func TestEveryErrorPermissionDeniedRefusalIsTyped(t *testing.T) {
	g := guardrules.Rollout(t)
	allowed := map[string]bool{
		"permissionDeniedf": true, "markPermissionDenied": true,
		"wrapSoDPermissionDenied": true, "wrapRiskExceptionPermissionDenied": true,
		"shareRefusal": true,
	}
	files, err := srcpath.CoreFamilyGoFiles()
	require.NoError(g, err)
	fset := token.NewFileSet()
	var bad []string
	for _, f := range files {
		file, err := parser.ParseFile(fset, f, nil, 0)
		require.NoError(g, err)
		var stack []ast.Node
		ast.Inspect(file, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, n)
			call, ok := n.(*ast.CallExpr)
			if !ok || !isI18nT(call, "ErrorPermissionDenied") {
				return true
			}
			for _, anc := range stack {
				// shareRefusal wraps a sentinel that itself matches ErrPermissionDenied.
				if fd, ok := anc.(*ast.FuncDecl); ok && fd.Name.Name == "shareRefusal" {
					return true
				}
				if c, ok := anc.(*ast.CallExpr); ok {
					if id, ok := c.Fun.(*ast.Ident); ok && allowed[id.Name] {
						return true
					}
					if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "refuseBreakGlass" && mentionsIdent(c, "ErrPermissionDenied") {
						return true
					}
				}
			}
			bad = append(bad, fset.Position(call.Pos()).String())
			return true
		})
	}
	require.Empty(g, bad, "i18n ErrorPermissionDenied refusals not typed with ErrPermissionDenied")
}

// untypedSoDRefusals returns the positions of fmt.Errorf calls in src that
// build the "separation-of-duties violation" refusal text outside
// wrapSoDPermissionDenied.
func untypedSoDRefusals(fset *token.FileSet, file *ast.File) []string {
	var bad []string
	var stack []ast.Node
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Errorf" {
			return true
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok || !strings.Contains(lit.Value, "separation-of-duties violation") {
			return true
		}
		for _, anc := range stack[:len(stack)-1] {
			if c, ok := anc.(*ast.CallExpr); ok {
				if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "wrapSoDPermissionDenied" {
					return true
				}
			}
		}
		bad = append(bad, fset.Position(call.Pos()).String())
		return true
	})
	return bad
}

// TestEverySoDBlockedRefusalIsTyped: each preventive SoD gate in sod.go (user
// grant, machine grant, group join, group role grant, create-user grant set)
// builds its refusal inside wrapSoDPermissionDenied, so it matches
// ErrSoDPermissionDenied and ErrPermissionDenied. It checks the refusal texts
// in sod.go only; the behaviour of each gate is TestSoDRefusalIsTyped_*.
func TestEverySoDBlockedRefusalIsTyped(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "sod.go", nil, 0)
	require.NoError(t, err)
	require.Empty(t, untypedSoDRefusals(fset, file), "SoD refusals not wrapped in wrapSoDPermissionDenied")

	// Calibration: the scan flags an untyped refusal and spares a typed one.
	const src = `package p
func a() error { return fmt.Errorf("cannot x: a separation-of-duties violation with %q", p) }
func b() error { return wrapSoDPermissionDenied(fmt.Errorf("cannot x: a separation-of-duties violation with %q", p)) }`
	cal, err := parser.ParseFile(fset, "calibration", src, 0)
	require.NoError(t, err)
	require.Len(t, untypedSoDRefusals(fset, cal), 1)
}

func isI18nT(call *ast.CallExpr, key string) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "T" || len(call.Args) == 0 {
		return false
	}
	if x, ok := sel.X.(*ast.Ident); !ok || x.Name != "i18n" {
		return false
	}
	lit, ok := call.Args[0].(*ast.BasicLit)
	return ok && lit.Value == `"`+key+`"`
}

func mentionsIdent(n ast.Node, name string) bool {
	found := false
	ast.Inspect(n, func(x ast.Node) bool {
		if id, ok := x.(*ast.Ident); ok && id.Name == name {
			found = true
		}
		return !found
	})
	return found
}
