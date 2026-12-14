package guards

// pat_scope_readonly_allowlist_guard_test.go — ADR-042 row 042-C5, the read-only allow-list
// of TestPATScopeIsImmutable (patReadOnlyStoreMethods).
//
// LockPersonalAccessTokenForShare is a PAT storage method whose name does not start with one
// of the verbs the guard accepts (Create/List/Get/Count/Revoke/BulkRevoke/Touch). It only
// locks and re-reads a row (the F-042-1 parent re-check of a PAT mint), so it is allowed by
// exact name. These tests keep that allowance honest: the guard stays red for a sibling that
// is not on the list, and an entry stays on the list only while its signature carries no
// scope and its implementation holds no write to a token row.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// The mutants are deliberately named siblings of the allowed method: one that takes a scope
// and rewrites it, one that merely sounds like the allowed lock, one with an unrelated verb.
// They live in a throwaway source file, never in production code.
func TestPATScopeGuard_ReadOnlyAllowListIsExactNames(t *testing.T) {
	src := `package storage

import "context"

type PATStore interface {
	LockPersonalAccessTokenForShare(ctx context.Context, id uint) (*Token, error)
	LockPersonalAccessTokenForShareAndSetScopes(ctx context.Context, id uint, scopes []string) error
	LockPersonalAccessTokenForUpdate(ctx context.Context, id uint) (*Token, error)
	LockPersonalAccessTokenForShare2(ctx context.Context, id uint) (*Token, error)
	GetPersonalAccessTokenByID(ctx context.Context, id uint) (*Token, error)
}
`
	path := filepath.Join(t.TempDir(), "iface.go")
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	bad, seen := scanPATStoreMethods(t, []string{path})
	want := []string{
		"iface.go:PATStore.LockPersonalAccessTokenForShare2",
		"iface.go:PATStore.LockPersonalAccessTokenForShareAndSetScopes",
		"iface.go:PATStore.LockPersonalAccessTokenForUpdate",
	}
	if !slices.Equal(bad, want) || seen != 5 {
		t.Fatalf("scan of the mutant interface:\n got  %q (seen %d)\n want %q (seen 5)", bad, seen, want)
	}
}

// Every allow-listed method must (1) exist in the PAT storage interface, (2) take nothing
// but a context and an id, so no scope can reach it, and (3) have an implementation in
// internal/storage/store that scanPATCoreWrites finds no scope write or row rewrite in.
//
// dir-listing-ok: lists internal/storage/store (the implementations it scans), not core sources
func TestPATScopeGuard_ReadOnlyAllowListEntriesCannotWriteScope(t *testing.T) {
	root := srcpath.RepoRoot()
	ifacePath := filepath.Join(root, "internal", "core", "storage", "iface_pat.go")
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, ifacePath, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	sigs := map[string]*ast.FuncType{}
	ast.Inspect(f, func(n ast.Node) bool {
		if it, ok := n.(*ast.InterfaceType); ok {
			for _, m := range it.Methods.List {
				if ft, ok := m.Type.(*ast.FuncType); ok {
					for _, name := range m.Names {
						sigs[name.Name] = ft
					}
				}
			}
		}
		return true
	})

	implFiles, err := filepath.Glob(filepath.Join(root, "internal", "storage", "store", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	implFiles = slices.DeleteFunc(implFiles, func(p string) bool { return strings.HasSuffix(p, "_test.go") })

	for name, reason := range patReadOnlyStoreMethods {
		if reason == "" {
			t.Errorf("%s: an allow-list entry needs a reason", name)
		}
		ft, ok := sigs[name]
		if !ok {
			t.Errorf("%s is on the read-only allow-list but is not a method of internal/core/storage/iface_pat.go: drop the entry", name)
			continue
		}
		var params []string
		for _, p := range ft.Params.List {
			ty := exprType(p.Type)
			for range max(len(p.Names), 1) {
				params = append(params, ty)
			}
		}
		if !slices.Equal(params, []string{"context.Context", "uint"}) {
			t.Errorf("%s takes %q: a read-only lock takes (context.Context, uint) and nothing that could carry a scope", name, params)
		}

		found := false
		for _, path := range implFiles {
			pf, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			if !slices.ContainsFunc(pf.Decls, func(d ast.Decl) bool {
				fd, ok := d.(*ast.FuncDecl)
				return ok && fd.Recv != nil && fd.Name.Name == name
			}) {
				continue
			}
			found = true
			if got := scanPATCoreWrites(t, []string{path}, func(p string) string { return filepath.Base(p) }); len(got) != 0 {
				t.Errorf("%s: implementation file holds a PAT row write %q; a method on the read-only allow-list must not write", name, got)
			}
		}
		if !found {
			t.Errorf("%s: no implementation found under internal/storage/store: the check would be vacuous", name)
		}
	}
}

// exprType renders the simple parameter types the allow-list accepts.
func exprType(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		if x, ok := e.X.(*ast.Ident); ok {
			return x.Name + "." + e.Sel.Name
		}
	}
	return "?"
}
