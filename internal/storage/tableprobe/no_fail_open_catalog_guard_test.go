package tableprobe_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// This file extends TestNoFailOpenHasTable (#5095) to the other catalog reads
// that return a bare bool (#5111): gorm's Migrator().HasColumn and HasIndex
// (both discard the catalog query's error, like HasTable), the catalog helpers
// of internal/storage and internal/storage/store whose old form returned a lone
// bool (storeTableExists and its siblings), and the by-design bare helpers
// (tableExists, columnExists, indexExists) inside the functions that decide
// something from the answer. A failed read must never read as "absent".

// migratorMethodExempt are the non-test files that may still call gorm's
// Migrator().HasColumn / HasIndex, with why a failed query read as "absent"
// decides nothing that matters there. A new call that skips a trigger, a
// fence, a check or a data rewrite when the column or index looks absent uses
// tableprobe.HasColumn instead.
var migratorMethodExempt = map[string]string{
	"internal/storage/migrate_access.go":        addIfMissing,
	"internal/storage/migrate_audit.go":         addIfMissing,
	"internal/storage/migrate_auth.go":          addIfMissing,
	"internal/storage/migrate_compliance.go":    addIfMissing,
	"internal/storage/migrate_dynamic.go":       addIfMissing,
	"internal/storage/migrate_groups.go":        addIfMissing,
	"internal/storage/migrate_machine.go":       addIfMissing,
	"internal/storage/migrate_notifications.go": addIfMissing,
	"internal/storage/migrate_projects.go":      addIfMissing,
	"internal/storage/migrate_secrets.go":       addIfMissing,
	"internal/storage/migrate_users.go":         addIfMissing,
	// Builds missing audit list indexes inside the SQLite migration
	// transaction; a skipped index only costs performance. Owned by the audit
	// write path sessions.
	"internal/storage/store/audit_list_indexes.go": "index maintenance only",
}

// addIfMissing is the reason shared by the migration steps of the shape
// `if !m.HasColumn(...) { m.AddColumn(...) }`: a failed read reads as
// "absent", and the ADD COLUMN / CREATE INDEX that follows fails on an object
// that exists, which aborts the migration (loud), or succeeds because it was
// absent.
const addIfMissing = "add-if-missing migration step: a wrong \"absent\" ends in a loud ADD COLUMN / CREATE INDEX error"

// errorReturningProbes are the catalog helpers that must return (bool, error):
// a lone bool is how the error got dropped (#5111). Keyed by name, each is
// declared in a non-test file under internal/storage.
var errorReturningProbes = []string{
	"storeTableExists",
	"secretNodesTableExists",
	"secretNodeCacheEpochColumnExists",
	"tableExistsRaw",
	"columnExistsRaw",
	"tableExistsErr",
	"columnExistsErr",
}

// bareProbes are the helpers that do read a failed query as "absent": fine
// where the "absent" branch ends in a step that fails loudly (the migration
// steps), not where it skips a check or rewrites data.
var bareProbes = map[string]bool{"tableExists": true, "columnExists": true, "indexExists": true}

// bareProbeForbidden lists where those bare helpers must not be called: the
// functions whose "absent" answer skips the schema-epoch downgrade refusal or
// rebuilds a role-grant table with columns defaulted (privilege scope and
// expiry would be lost). An empty list is the whole file.
var bareProbeForbidden = map[string][]string{
	"internal/storage/factory_schema_epoch.go": nil,
	"internal/storage/schema_epoch_current.go": nil,
	"internal/storage/schema_epoch_export.go":  nil,
	"internal/storage/factory.go":              {"rebuildRolePKIfNeeded", "rebuildRolePKSQLite"},
}

// catalogScan is what one file contributes: the findings, and which exempt or
// listed names it actually exercised (so a stale row is reported).
type catalogScan struct {
	found        []string
	migratorSeen map[string]bool // file calls HasColumn or HasIndex
	declared     map[string]bool // errorReturningProbes name declared here
	forbidSeen   map[string]bool // file (or func) in bareProbeForbidden present
}

func newCatalogScan() *catalogScan {
	return &catalogScan{migratorSeen: map[string]bool{}, declared: map[string]bool{}, forbidSeen: map[string]bool{}}
}

// scanCatalogFile applies the three rules to one parsed non-test file. rel is
// the slash path from the repository root.
func scanCatalogFile(s *catalogScan, rel string, fset *token.FileSet, f *ast.File) {
	at := func(n ast.Node) string { return rel + ":" + strconv.Itoa(fset.Position(n.Pos()).Line) }
	inStorage := strings.HasPrefix(rel, "internal/storage/")

	// Rule 1: Migrator().HasColumn / HasIndex.
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "HasColumn" || sel.Sel.Name == "HasIndex") {
			// tableprobe.HasColumn is the error-returning replacement.
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "tableprobe" {
				return true
			}
			s.migratorSeen[rel] = true
			if _, exempt := migratorMethodExempt[rel]; !exempt {
				s.found = append(s.found, at(call)+": gorm's "+sel.Sel.Name+" reads a failed query as \"absent\" (#5111); use tableprobe.HasColumn and handle its error, "+
					"or, if a wrong answer decides nothing, add the file to migratorMethodExempt with the reason")
			}
		}
		return true
	})

	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		// Rule 2: the listed catalog helpers return (bool, error).
		if inStorage && fn.Recv == nil {
			for _, name := range errorReturningProbes {
				if fn.Name.Name != name {
					continue
				}
				s.declared[name] = true
				if !returnsBoolError(fn) {
					s.found = append(s.found, at(fn)+": "+name+" must return (bool, error): a lone bool reads a failed catalog query as \"absent\" (#5111)")
				}
			}
		}
		// Rule 3: no bare probe inside the listed decision sites.
		funcs, listed := bareProbeForbidden[rel]
		if !listed || fn.Body == nil {
			continue
		}
		if len(funcs) > 0 && !slices.Contains(funcs, fn.Name.Name) {
			continue
		}
		s.forbidSeen[rel+"#"+fn.Name.Name] = true
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if id, ok := call.Fun.(*ast.Ident); ok && bareProbes[id.Name] {
					s.found = append(s.found, at(call)+": "+id.Name+" in "+fn.Name.Name+" reads a failed catalog query as \"absent\" (#5111); use "+id.Name+"Err and return its error")
				}
			}
			return true
		})
	}
}

func returnsBoolError(fn *ast.FuncDecl) bool {
	res := fn.Type.Results
	if res == nil || res.NumFields() != 2 {
		return false
	}
	first, ok1 := res.List[0].Type.(*ast.Ident)
	last := res.List[len(res.List)-1].Type
	second, ok2 := last.(*ast.Ident)
	return ok1 && ok2 && first.Name == "bool" && second.Name == "error"
}

// scanSource parses src as the file rel and scans it.
func scanSource(t *testing.T, s *catalogScan, rel, src string) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	scanCatalogFile(s, rel, fset, f)
}

// TestNoFailOpenCatalogHelpers (#5111): see the file comment. Recognises calls
// of methods named HasColumn / HasIndex (db.Migrator().HasColumn(...), m.HasColumn(...)
// on a saved migrator) and the helper names listed above; it does not follow a
// method value or interface they were assigned to, does not see a helper under
// another name that drops the error the same way (the sweep that built these
// lists read every catalog query in internal/storage by hand), and does not
// cover cli/ or operator/ (separate modules).
func TestNoFailOpenCatalogHelpers(t *testing.T) {
	g := guardrules.Rollout(t)
	root := srcpath.RepoRoot()
	s := newCatalogScan()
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
			rel, _ := filepath.Rel(root, path)
			scanSource(t, s, filepath.ToSlash(rel), string(src))
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	sort.Strings(s.found)
	for _, f := range s.found {
		g.Errorf("%s", f)
	}
	for file := range migratorMethodExempt {
		if !s.migratorSeen[file] {
			g.Errorf("migratorMethodExempt names %s, which no longer calls HasColumn or HasIndex: remove the row", file)
		}
	}
	for _, name := range errorReturningProbes {
		if !s.declared[name] {
			g.Errorf("errorReturningProbes names %s, which is no longer declared under internal/storage: remove it", name)
		}
	}
	for file, funcs := range bareProbeForbidden {
		if len(funcs) == 0 {
			if !hasPrefixKey(s.forbidSeen, file+"#") {
				g.Errorf("bareProbeForbidden names %s, which has no function bodies to scan: remove the row", file)
			}
			continue
		}
		for _, fn := range funcs {
			if !s.forbidSeen[file+"#"+fn] {
				g.Errorf("bareProbeForbidden names %s in %s, which no longer exists: remove it", fn, file)
			}
		}
	}
}

func hasPrefixKey(m map[string]bool, prefix string) bool {
	for k := range m {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return false
}

// TestNoFailOpenCatalogHelpers_PlantedViolations proves the guard goes red on
// each shape it names, and stays green on the shapes that are fine (both
// directions, per the repo's guard rule).
func TestNoFailOpenCatalogHelpers_PlantedViolations(t *testing.T) {
	const (
		plantedStore = "internal/storage/store/planted.go"
		plantedOther = "internal/somewhere/planted.go"
	)
	cases := []struct {
		name string
		rel  string
		src  string
		want string // substring of the single expected finding; "" means clean
	}{
		{"HasColumn call", plantedOther, `package p
func f(db D) { if !db.Migrator().HasColumn("t", "c") { return } }`, "HasColumn reads a failed query"},
		{"HasIndex call on a saved migrator", plantedOther, `package p
func f(m M) bool { return m.HasIndex("t", "i") }`, "HasIndex reads a failed query"},
		{"HasColumn in an exempt file", "internal/storage/migrate_users.go", `package p
func f(m M) bool { return m.HasColumn("t", "c") }`, ""},
		{"tableprobe.HasColumn", plantedOther, `package p
func f(db D) (bool, error) { return tableprobe.HasColumn(db, "t", "c") }`, ""},
		{"storeTableExists returning a lone bool", plantedStore, `package store
func storeTableExists(db D, table string) bool { return false }`, "storeTableExists must return (bool, error)"},
		{"storeTableExists returning (bool, error)", plantedStore, `package store
func storeTableExists(db D, table string) (bool, error) { return false, nil }`, ""},
		{"columnExistsRaw returning (bool, bool)", plantedStore, `package store
func columnExistsRaw(db D, t, c string) (bool, bool) { return false, false }`, "columnExistsRaw must return (bool, error)"},
		{"bare tableExists in the schema-epoch check", "internal/storage/factory_schema_epoch.go", `package storage
func checkSchemaEpochFor(db D) error { if !tableExists(db, "system_metadata") { return nil }; return nil }`, "tableExists in checkSchemaEpochFor"},
		{"bare columnExists in the role PK rebuild", "internal/storage/factory.go", `package storage
func rebuildRolePKSQLite(db D) error { _ = columnExists(db, "t", "expires_at"); return nil }`, "columnExists in rebuildRolePKSQLite"},
		{"bare tableExists in a migration step", "internal/storage/factory.go", `package storage
func migrateSomething(db D) error { _ = tableExists(db, "t"); return nil }`, ""},
		{"tableExistsErr in the schema-epoch check", "internal/storage/factory_schema_epoch.go", `package storage
func checkSchemaEpochFor(db D) error { _, err := tableExistsErr(db, "system_metadata"); return err }`, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newCatalogScan()
			scanSource(t, s, c.rel, c.src)
			switch {
			case c.want == "" && len(s.found) != 0:
				t.Fatalf("clean source flagged: %v", s.found)
			case c.want != "" && len(s.found) != 1:
				t.Fatalf("want exactly one finding containing %q, got %v", c.want, s.found)
			case c.want != "" && !strings.Contains(s.found[0], c.want):
				t.Fatalf("finding %q does not contain %q", s.found[0], c.want)
			}
		})
	}
}
