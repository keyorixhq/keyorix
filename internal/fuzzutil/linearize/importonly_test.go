package linearize

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// TestLinearizeImportedOnlyFromTests checks the package doc's "test-only"
// claim: no NON-test .go file anywhere in the repo may import this package (it
// would link porcupine into a shipped binary). Same walk as resguard's
// TestResguardImportedOnlyFromTests; if srcpath.RepoRoot cannot resolve the
// checkout (binary run away from it) the test skips rather than passing blind.
func TestLinearizeImportedOnlyFromTests(t *testing.T) {
	root := repoRootOrSkip(t)
	const importPath = `"github.com/keyorixhq/keyorix/internal/fuzzutil/linearize"`

	var offenders []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "vendor" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, e := os.ReadFile(p) // #nosec G304 -- walking this repo's own tree
		if e != nil {
			return nil
		}
		if strings.Contains(string(b), importPath) {
			rel, _ := filepath.Rel(root, p)
			offenders = append(offenders, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if len(offenders) > 0 {
		t.Fatalf("linearize is test-only but is imported by non-test file(s): %s", strings.Join(offenders, ", "))
	}
}

func repoRootOrSkip(t *testing.T) string {
	t.Helper()
	var root string
	func() {
		defer func() {
			if recover() != nil {
				root = ""
			}
		}()
		root = srcpath.RepoRoot()
	}()
	if root == "" {
		t.Skip("repo root not resolvable (binary run away from checkout)")
	}
	return root
}
