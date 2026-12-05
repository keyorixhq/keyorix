package tableprobe_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// hasTableExempt are the non-test files under internal/ and server/ that may
// still call gorm's Migrator().HasTable, with why a failed query read as "no
// table" decides nothing that matters there. Keep it short: a new call that
// skips a fence, a key step, an audit write or an authorization check when the
// table looks absent uses tableprobe.Exists instead.
var hasTableExempt = map[string]string{
	// Offline `admin tls status`: a failed probe prints "no private CA" and
	// exits non-zero; it decides nothing and writes nothing.
	"server/admin/tls_status.go": "read-only status output",
	// Builds missing audit list indexes inside the SQLite migration
	// transaction; a skipped table only skips an index (performance). Owned by
	// the audit write path sessions.
	"internal/storage/store/audit_list_indexes.go": "index maintenance only",
}

// TestNoFailOpenHasTable (#5095): gorm's HasTable (the SQLite dialect and
// gorm.io/driver/postgres alike) discards its catalog query's error, so a
// closed or failing database reads as "table absent" and a check guarded by it
// passes with nothing read. Recognises any call of a method named HasTable
// (db.Migrator().HasTable(...), m.HasTable(...) on a saved migrator); it does
// not follow HasTable through a function value or an interface it was
// assigned to, and does not cover cli/ or operator/ (separate modules).
func TestNoFailOpenHasTable(t *testing.T) {
	g := guardrules.Rollout(t)
	root := srcpath.RepoRoot()
	seen := map[string]bool{}
	var found []string
	for _, dir := range []string{"internal", "server"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			src, err := os.ReadFile(path) // #nosec G304 -- walking the repository
			if err != nil {
				return err
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "HasTable" {
					seen[rel] = true
					if _, exempt := hasTableExempt[rel]; !exempt {
						found = append(found, rel+":"+strconv.Itoa(fset.Position(call.Pos()).Line))
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	sort.Strings(found)
	for _, at := range found {
		g.Errorf("%s: gorm's HasTable reads a failed query as \"no table\" (#5095); use tableprobe.Exists and handle its error, "+
			"or, if a wrong answer decides nothing (no fence, key step, audit write or authorization check), add the file to hasTableExempt with the reason", at)
	}
	for file := range hasTableExempt {
		if !seen[file] {
			g.Errorf("hasTableExempt names %s, which no longer calls HasTable: remove the row", file)
		}
	}
}
