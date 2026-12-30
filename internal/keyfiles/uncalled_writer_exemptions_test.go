package keyfiles

// uncalled_writer_exemptions_test.go (KEY-LOCK-TAILS-1 item 4): a writer
// exempt from the atomic-write and manifest checks because nothing calls it
// is checked for that. Before, "no non-test caller" was a sentence in
// directWriteExemptions and nothing failed when a caller appeared.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

const modulePath = "github.com/keyorixhq/keyorix"

// uncalledWriterExemptions are the directWriteExemptions /
// manifestWriterExemptions entries whose reason is that no non-test code
// calls the function ("<package dir>:<func>", package-level functions only).
var uncalledWriterExemptions = []string{
	"internal/encryptionops:CopyFile",
}

// helperReferences returns every non-test reference to the package-level
// function name of the package in pkgDir (relative to root), anywhere under
// root: a bare identifier inside that package other than the declaration, or
// pkg.name through an import of it elsewhere. A reference, not only a call:
// a function value passed on is a caller too. Files that do not contain name
// are not parsed. What it does not see: a dot-import, reflection, a copy of
// the function under another name.
func helperReferences(t *testing.T, root, pkgDir, name string) []string {
	t.Helper()
	importPath := modulePath + "/" + pkgDir
	var refs []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".scratch", "node_modules", "vendor", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !strings.Contains(string(src), name) {
			return nil
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		inPkg := filepath.ToSlash(filepath.Dir(rel)) == pkgDir
		aliases := map[string]bool{}
		for _, imp := range f.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); p == importPath {
				alias := filepath.Base(pkgDir)
				if imp.Name != nil {
					alias = imp.Name.Name
				}
				aliases[alias] = true
			}
		}
		var decl *ast.Ident
		for _, dd := range f.Decls {
			if fd, ok := dd.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Name.Name == name {
				decl = fd.Name
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok && aliases[id.Name] && x.Sel.Name == name {
					refs = append(refs, fset.Position(x.Pos()).String())
				}
				return !inPkg // inside the package a selector's Sel is a field or method, not the function
			case *ast.Ident:
				if inPkg && x.Name == name && x != decl {
					refs = append(refs, fset.Position(x.Pos()).String())
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(refs)
	return refs
}

// It reports through guardrules.Rollout; its report-only rollout row was
// removed after a green nightly (#6355), so it blocks.
func TestUncalledWriterExemptions_HaveNoCaller(t *testing.T) {
	g := guardrules.Rollout(t)
	root := repoRoot(t)
	for _, key := range uncalledWriterExemptions {
		_, inDirect := directWriteExemptions[key]
		_, inManifest := manifestWriterExemptions[key]
		if !inDirect && !inManifest {
			g.Errorf("uncalledWriterExemptions has %s, which no writer exemption lists any more: remove the entry", key)
			continue
		}
		pkgDir, name, _ := strings.Cut(key, ":")
		if refs := helperReferences(t, root, pkgDir, name); len(refs) > 0 {
			g.Errorf("%s is exempt from the key-writer checks because nothing calls it, but non-test code refers to it "+
				"at %s. It truncates its destination in place: do not use it for key material (stage and rename, as "+
				"CreateMigrateBackup/RestoreBackup do), or move it to test code; then drop its exemptions",
				key, strings.Join(refs, ", "))
		}
	}
}

// TestHelperReferences_SeesACaller watches the check go red: a caller in
// another package, by its import alias and through a function value, and one
// inside the package.
func TestHelperReferences_SeesACaller(t *testing.T) {
	root := t.TempDir()
	write := func(rel, src string) {
		t.Helper()
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("internal/encryptionops/copy.go", "package encryptionops\n\nfunc CopyFile(a, b, c string) error { return nil }\n")
	if refs := helperReferences(t, root, "internal/encryptionops", "CopyFile"); len(refs) != 0 {
		t.Fatalf("the declaration alone counted as a caller: %v", refs)
	}
	write("internal/encryptionops/use.go", "package encryptionops\n\nfunc use() { _ = CopyFile(\"\", \"\", \"\") }\n")
	write("server/admin/use.go", "package admin\n\nimport ops \""+modulePath+"/internal/encryptionops\"\n\n"+
		"var f = ops.CopyFile\n")
	write("server/admin/use_test.go", "package admin\n\nimport \""+modulePath+"/internal/encryptionops\"\n\n"+
		"var g = encryptionops.CopyFile\n")
	refs := helperReferences(t, root, "internal/encryptionops", "CopyFile")
	if len(refs) != 2 || !strings.Contains(refs[0], "internal/encryptionops/use.go") || !strings.Contains(refs[1], "server/admin/use.go") {
		t.Fatalf("want the in-package call and the aliased function value (not the test file), got %v", refs)
	}
}
