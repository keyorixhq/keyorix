package keyfiles

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// The key-material-writer guard (TestEveryKeyMaterialWriterUpdatesTheManifest)
// exempts internal/encryptionops.CopyFile because it has no non-test caller.
// That reason is a claim about the rest of the tree, so it is checked here:
// the exemption holds only while the helper exists in a non-test file and no
// non-test file references it. A caller makes it a key writer the guard
// would have to judge (it copies in place, with O_TRUNC), so the exemption
// must be revisited, not left to rot.

const (
	copyFileHelperKey = "internal/encryptionops:CopyFile"
	copyFileHelperPkg = "github.com/keyorixhq/keyorix/internal/encryptionops"
	copyFileHelperDir = "internal/encryptionops"
)

// copyFileExemptionProblems scans every non-test .go file under root and
// returns the reasons the CopyFile exemption no longer holds: the helper is
// gone from non-test code (deleted, or moved into a _test.go file), or a
// non-test file references it (a call or a function value), either as
// <alias>.CopyFile through an import of internal/encryptionops or as a bare
// CopyFile inside that package. Files that do not mention CopyFile are not
// parsed, which keeps the walk cheap.
func copyFileExemptionProblems(t testing.TB, root string) []string {
	t.Helper()
	skipDirs := []string{".git", ".scratch", "node_modules", "tmp", "vendor", "web"}
	var problems []string
	declared := false
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && slices.Contains(skipDirs, d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if !bytes.Contains(src, []byte("CopyFile")) {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, p, src, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		inHelperPkg := path.Dir(rel) == copyFileHelperDir
		alias := ""
		for _, imp := range f.Imports {
			if strings.Trim(imp.Path.Value, `"`) != copyFileHelperPkg {
				continue
			}
			alias = "encryptionops"
			if imp.Name != nil {
				alias = imp.Name.Name
			}
		}
		declPos := token.NoPos // the helper's own name is not a reference
		for _, decl := range f.Decls {
			if fd, ok := decl.(*ast.FuncDecl); ok && inHelperPkg && fd.Recv == nil && fd.Name.Name == "CopyFile" {
				declared = true
				declPos = fd.Name.Pos()
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok && alias != "" && id.Name == alias && x.Sel.Name == "CopyFile" {
					problems = append(problems, rel+":"+strconv.Itoa(fset.Position(x.Pos()).Line)+" references encryptionops.CopyFile")
				}
			case *ast.Ident:
				if inHelperPkg && x.Name == "CopyFile" && x.Pos() != declPos {
					problems = append(problems, rel+":"+strconv.Itoa(fset.Position(x.Pos()).Line)+" references CopyFile inside internal/encryptionops")
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	if !declared {
		problems = append(problems, "no non-test file of "+copyFileHelperDir+" declares CopyFile any more (deleted, or now test-only)")
	}
	if len(problems) > 0 {
		problems = append(problems, "directWriteExemptions says "+copyFileHelperKey+" has no non-test caller; with a caller it is a key writer the guard must judge. Remove the exemption and make CopyFile stage and rename (or call it only on non-key files and say why), or delete the helper and its exemption")
	}
	slices.Sort(problems)
	return problems
}

// TestCopyFileExemption_NoNonTestCaller is the live check: the tree today has
// no non-test reference to CopyFile. Like the writer guard it reports through
// the same rollout wrapper, so it is report-only on pull requests while that
// guard's docs/guard-rollout.d row exists.
func TestCopyFileExemption_NoNonTestCaller(t *testing.T) {
	g := guardrules.Rollout(t)
	for _, p := range copyFileExemptionProblems(g, repoRoot(t)) {
		g.Errorf("%s", p)
	}
}

// TestCopyFileExemptionCheck_ReportsACallerAndAMissingHelper watches the check
// go red on a fixture tree: a caller through an aliased import, a bare caller
// inside the helper's package, a function value, and a helper that is only in a
// test file. A _test.go caller and the helper's own declaration stay green.
func TestCopyFileExemptionCheck_ReportsACallerAndAMissingHelper(t *testing.T) {
	write := func(root, rel, src string) {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	helper := "package encryptionops\n\nfunc CopyFile(a, b, c string) error { return nil }\n"

	green := t.TempDir()
	write(green, "internal/encryptionops/copy.go", helper)
	write(green, "internal/encryptionops/copy_test.go", "package encryptionops\n\nfunc TestX() { _ = CopyFile(\"a\", \"b\", \"c\") }\n")
	write(green, "cmd/x/x_test.go", "package x\n\nimport eo \""+copyFileHelperPkg+"\"\n\nvar _ = eo.CopyFile\n")
	if got := copyFileExemptionProblems(t, green); len(got) != 0 {
		t.Fatalf("clean tree reported problems: %q", got)
	}

	red := t.TempDir()
	write(red, "internal/encryptionops/copy.go", helper)
	write(red, "cmd/x/x.go", "package x\n\nimport eo \""+copyFileHelperPkg+"\"\n\nfunc F() error { return eo.CopyFile(\"a\", \"b\", \"c\") }\n")
	write(red, "internal/encryptionops/use.go", "package encryptionops\n\nvar fn = CopyFile\n")
	got := strings.Join(copyFileExemptionProblems(t, red), "\n")
	for _, want := range []string{
		"cmd/x/x.go:5 references encryptionops.CopyFile",
		"internal/encryptionops/use.go:3 references CopyFile inside internal/encryptionops",
		"directWriteExemptions says " + copyFileHelperKey,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}

	testOnly := t.TempDir()
	write(testOnly, "internal/encryptionops/copy_test.go", helper)
	if got := copyFileExemptionProblems(t, testOnly); len(got) != 2 || !strings.Contains(got[0], "declares CopyFile any more") && !strings.Contains(got[1], "declares CopyFile any more") {
		t.Fatalf("test-only helper: problems = %q", got)
	}
}
