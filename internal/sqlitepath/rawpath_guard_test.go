package sqlitepath_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// The family this guard stops: storage.database.path may carry a SQLite URI or
// DSN suffix ("file:/data/k.db?_pragma=..."), and the server opens the file
// sqlitepath.DatabaseFile names. A caller that stats, opens, reads or copies
// the RAW string finds NotExist for a live database and acts on that (SQLITE-
// PATH-FAMILY-1: upgrade grace reported a live database as a fresh install,
// the backup free-space precheck was skipped, the startup permission check
// waved a world-readable database through as "first boot").
//
// What it checks (static, per function, non-test files of the whole repo): a
// function that passes an expression reading a `.Database.Path` selector, or a
// local variable assigned from one, to os.Stat/Lstat/Open/OpenFile/ReadFile/
// Create, secretenv.OpenRegular(Named) or a copy...File helper, and that never
// calls sqlitepath.DatabaseFile, is a finding. A new finding is either fixed
// (resolve the path first) or listed with a reason in its own
// rawpath_allow_<slug>_test.go file (registerRawPathAllowance), never by
// appending to the table.
//
// What it does NOT check: a path handed to another function (a callee that
// takes dbPath as a parameter is not followed), a function that calls
// DatabaseFile on one path and stats another, and any path read from a
// variable that does not come from a `.Database.Path` selector in the same
// function. Those stay with the per-site tests of each fixed caller.
// Directory derivations (filepath.Dir of the raw string, the witness path, the
// restore-journal Dir) are the sibling guard
// TestNoRawDatabasePathReachesADirectoryDerivation, below.

type rawPathFinding struct {
	File, Func string
	Line       int
	Sink       string
}

func (f rawPathFinding) key() string { return f.File + ":" + f.Func }

var rawPathSinks = map[string]bool{
	"os.Stat": true, "os.Lstat": true, "os.Open": true, "os.OpenFile": true, "os.ReadFile": true, "os.Create": true,
	"secretenv.OpenRegular": true, "secretenv.OpenRegularNamed": true,
}

// rawPathResolvers are functions other than sqlitepath.DatabaseFile that
// return what it returns (the guard checks each one calls it).
var rawPathResolvers = map[string]bool{"localStorageDBFile": true}

// databaseFileCallers is filled by the scan: every function that calls
// sqlitepath.DatabaseFile.
var databaseFileCallers = map[string]bool{}

func isRawPathResolver(call *ast.CallExpr) bool {
	name := callName(call)
	return name == "sqlitepath.DatabaseFile" || rawPathResolvers[name]
}

var rawPathCopyHelper = regexp.MustCompile(`(?i)^copy\w*file\w*$`)

// rawPathAllowed is filled from init() in rawpath_allow_<slug>_test.go files
// (key "<repo-relative file>:<function>" -> reason). It is empty on purpose.
var rawPathAllowed = map[string]string{}

func registerRawPathAllowance(key, reason string) {
	if strings.TrimSpace(reason) == "" {
		panic("rawpath allowance " + key + " has no reason")
	}
	if _, dup := rawPathAllowed[key]; dup {
		panic("duplicate rawpath allowance " + key)
	}
	rawPathAllowed[key] = reason
}

func isDatabasePathSelector(e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Path" {
		return false
	}
	inner, ok := sel.X.(*ast.SelectorExpr)
	return ok && inner.Sel.Name == "Database"
}

func callName(call *ast.CallExpr) string {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return fn.Name
	case *ast.SelectorExpr:
		if x, ok := fn.X.(*ast.Ident); ok {
			return x.Name + "." + fn.Sel.Name
		}
		return fn.Sel.Name
	}
	return ""
}

// rawPathDirSinks are the directory derivations: they take the raw string and
// return a directory or a file beside it, so a DSN suffix or file: URI moves the
// result somewhere the server never looks (SQLITE-PATH-FAMILY-2, #5577: the
// restore journal and the rollback-protection witness).
var rawPathDirSinks = map[string]bool{"filepath.Dir": true, "path.Dir": true, "auditverify.WitnessPath": true}

// rawPathDirHelper is any other helper named *Dir or *Path (restorejournal.Dir,
// a local journalPath ...): a derivation by name. A Set* method is a setter that
// takes an already derived path (SetAuditHighWaterWitnessPath), not a derivation.
var rawPathDirHelper = regexp.MustCompile(`^\w*(Dir|Path)$`)

func isRawPathFileSink(name string) bool {
	return rawPathSinks[name] || rawPathCopyHelper.MatchString(name[strings.LastIndex(name, ".")+1:])
}

func isRawPathDirSink(name string) bool {
	last := name[strings.LastIndex(name, ".")+1:]
	return rawPathDirSinks[name] || (rawPathDirHelper.MatchString(last) && !strings.HasPrefix(last, "Set"))
}

// rawDirAllowed is filled from init() in rawpath_dir_allow_<slug>_test.go files
// (key "<repo-relative file>:<function>" -> reason), the sibling guard's own
// registry so a stale row in one guard never reads as stale in the other. It is
// empty on purpose.
var rawDirAllowed = map[string]string{}

func registerRawDirAllowance(key, reason string) {
	if strings.TrimSpace(reason) == "" {
		panic("rawpath dir allowance " + key + " has no reason")
	}
	if _, dup := rawDirAllowed[key]; dup {
		panic("duplicate rawpath dir allowance " + key)
	}
	rawDirAllowed[key] = reason
}

// scanRawPathFileOps returns the findings of one parsed file.
func scanRawPathFileOps(fset *token.FileSet, f *ast.File, rel string) []rawPathFinding {
	return scanRawPath(fset, f, rel, isRawPathFileSink)
}

// scanRawPathDirDerivations returns the directory-derivation findings of one parsed file.
func scanRawPathDirDerivations(fset *token.FileSet, f *ast.File, rel string) []rawPathFinding {
	return scanRawPath(fset, f, rel, isRawPathDirSink)
}

// scanRawPath returns the findings of one parsed file for the sinks isSink accepts.
func scanRawPath(fset *token.FileSet, f *ast.File, rel string, isSink func(string) bool) []rawPathFinding {
	var out []rawPathFinding
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		tainted := map[string]bool{}
		resolves := false
		taintedExpr := func(e ast.Expr) bool {
			found := false
			ast.Inspect(e, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					if isRawPathResolver(x) {
						return false // the resolved value is the real file
					}
				case *ast.SelectorExpr:
					if isDatabasePathSelector(x) {
						found = true
					}
				case *ast.Ident:
					if tainted[x.Name] {
						found = true
					}
				}
				return !found
			})
			return found
		}
		for changed := true; changed; {
			changed = false
			mark := func(lhs []ast.Expr, rhs []ast.Expr) {
				for i, l := range lhs {
					id, ok := l.(*ast.Ident)
					if !ok || id.Name == "_" || tainted[id.Name] {
						continue
					}
					src := rhs
					if len(rhs) == len(lhs) {
						src = rhs[i : i+1]
					}
					if slices.ContainsFunc(src, taintedExpr) {
						tainted[id.Name] = true
						changed = true
					}
				}
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.AssignStmt:
					mark(x.Lhs, x.Rhs)
				case *ast.ValueSpec:
					lhs := make([]ast.Expr, len(x.Names))
					for i, nm := range x.Names {
						lhs[i] = nm
					}
					mark(lhs, x.Values)
				}
				return true
			})
		}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok && isRawPathResolver(call) {
				resolves = true
				if callName(call) == "sqlitepath.DatabaseFile" {
					databaseFileCallers[fd.Name.Name] = true
				}
			}
			return true
		})
		if resolves {
			continue
		}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			name := callName(call)
			if !isSink(name) {
				return true
			}
			if slices.ContainsFunc(call.Args, taintedExpr) {
				out = append(out, rawPathFinding{File: rel, Func: fd.Name.Name, Line: fset.Position(call.Pos()).Line, Sink: name})
			}
			return true
		})
	}
	return out
}

func scanRawPathSource(t *testing.T, name, src string) []rawPathFinding {
	t.Helper()
	return scanRawPathSourceWith(t, name, src, scanRawPathFileOps)
}

func scanRawPathSourceWith(t *testing.T, name, src string, scan func(*token.FileSet, *ast.File, string) []rawPathFinding) []rawPathFinding {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	return scan(fset, f, name)
}

func scanRepoForRawPathFileOps(t *testing.T) []rawPathFinding {
	t.Helper()
	return scanRepoForRawPath(t, scanRawPathFileOps)
}

func scanRepoForRawPath(t *testing.T, scan func(*token.FileSet, *ast.File, string) []rawPathFinding) []rawPathFinding {
	t.Helper()
	root := srcpath.RepoRoot()
	var out []rawPathFinding
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch name := d.Name(); {
			case path == root:
			case strings.HasPrefix(name, "."), name == "node_modules", name == "vendor", name == "tmp", name == "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path) // #nosec G304 -- walking the repository's own tree
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, rel, src, parser.SkipObjectResolution)
		if err != nil {
			return fmt.Errorf("parse %s: %w", rel, err)
		}
		out = append(out, scan(fset, f, filepath.ToSlash(rel))...)
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key() < out[j].key() })
	return out
}

// TestNoRawDatabasePathReachesAFileOperation is the family guard (see the
// comment at the top of this file). Every finding must be fixed or allowed
// with a reason; an allowance that no longer matches a finding is stale.
func TestNoRawDatabasePathReachesAFileOperation(t *testing.T) {
	g := guardrules.Rollout(t)
	matched := map[string]bool{}
	findings := scanRepoForRawPathFileOps(t)
	for name := range rawPathResolvers {
		if !databaseFileCallers[name] {
			g.Errorf("resolver %q is listed in rawPathResolvers but no function of that name calls sqlitepath.DatabaseFile", name)
		}
	}
	for _, f := range findings {
		if _, ok := rawPathAllowed[f.key()]; ok {
			matched[f.key()] = true
			continue
		}
		g.Errorf("%s:%d: %s passes a storage.database.path value to %s without sqlitepath.DatabaseFile: a DSN suffix or file: URI "+
			"stats as NotExist and the caller treats a live database as absent. Resolve the path first, or add rawpath_allow_<slug>_test.go "+
			"in internal/sqlitepath with the reason", f.File, f.Line, f.Func, f.Sink)
	}
	for key, reason := range rawPathAllowed {
		if !matched[key] {
			g.Errorf("stale rawpath allowance %q (%s): no finding matches it any more; delete its file", key, reason)
		}
	}
}

// The scanner itself, on copies of real sites: the pre-fix upgradegrace.Inspect
// must be a finding, its fixed form and the other idioms must not.
func TestRawPathScanner(t *testing.T) {
	preFix := `package p
func Inspect(cfg *config.Config) State {
	if _, err := os.Stat(cfg.Storage.Database.Path); errors.Is(err, os.ErrNotExist) {
		return State{Fresh: true}
	}
	return State{}
}`
	viaLocal := `package p
func preflight(cfg *config.Config) error {
	dbPath := cfg.Storage.Database.Path
	if dbPath == "" {
		dbPath = "./secrets.db"
	}
	info, err := os.Stat(filepath.Clean(dbPath))
	_ = info
	return err
}`
	copyHelper := `package p
func snapshot(cfg *config.Config, dst string) error {
	return copyFile(cfg.Storage.Database.Path, dst)
}`
	fixed := `package p
func Inspect(cfg *config.Config) State {
	file, isRealFile := sqlitepath.DatabaseFile(cfg.Storage.Database.Path)
	if !isRealFile {
		return State{Fresh: true}
	}
	if _, err := os.Stat(file); err != nil {
		return State{Fresh: true}
	}
	return State{}
}`
	displayOnly := `package p
func show(cfg *config.Config) string {
	return filepath.Base(cfg.Storage.Database.Path)
}
func other(p string) error { _, err := os.Stat(p); return err }`

	for name, c := range map[string]struct {
		src  string
		want int
	}{"pre-fix site": {preFix, 1}, "via a local": {viaLocal, 1}, "copy helper": {copyHelper, 1}, "fixed": {fixed, 0}, "display only": {displayOnly, 0}} {
		if got := scanRawPathSource(t, "p.go", c.src); len(got) != c.want {
			t.Errorf("%s: %d findings, want %d: %+v", name, len(got), c.want, got)
		}
	}
}

// TestRawPathAllowanceRegistry: a row needs a reason and a unique key.
func TestRawPathAllowanceRegistry(t *testing.T) {
	saved := rawPathAllowed
	rawPathAllowed = map[string]string{}
	t.Cleanup(func() { rawPathAllowed = saved })

	registerRawPathAllowance("a.go:f", "reason")
	for name, fn := range map[string]func(){
		"empty reason": func() { registerRawPathAllowance("b.go:g", "  ") },
		"duplicate":    func() { registerRawPathAllowance("a.go:f", "again") },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: want a panic", name)
				}
			}()
			fn()
		}()
	}
}

func scanRepoForRawPathDirDerivations(t *testing.T) []rawPathFinding {
	t.Helper()
	return scanRepoForRawPath(t, scanRawPathDirDerivations)
}

// TestNoRawDatabasePathReachesADirectoryDerivation is the sibling of the guard
// above for the directory derivations it does not cover (see the comment at the
// top of this file): a function that passes an expression reading a
// `.Database.Path` selector, or a local assigned from one, to filepath.Dir,
// auditverify.WitnessPath or a *Dir/*Path helper, and never calls
// sqlitepath.DatabaseFile, is a finding. With an absolute "file:" URI kept by
// config.Load, the restore journal and the rollback-protection witness were
// derived from the raw string, so restore and server looked in different
// directories and both protections failed open (#5570, #5577, issue #5581).
func TestNoRawDatabasePathReachesADirectoryDerivation(t *testing.T) {
	g := guardrules.Rollout(t)
	matched := map[string]bool{}
	for _, f := range scanRepoForRawPathDirDerivations(t) {
		if _, ok := rawDirAllowed[f.key()]; ok {
			matched[f.key()] = true
			continue
		}
		g.Errorf("%s:%d: %s passes a storage.database.path value to %s without sqlitepath.DatabaseFile: a DSN suffix or file: URI "+
			"puts the derived directory or file beside a name the server never opens. Resolve the path first, or add "+
			"rawpath_dir_allow_<slug>_test.go in internal/sqlitepath with the reason", f.File, f.Line, f.Func, f.Sink)
	}
	for key, reason := range rawDirAllowed {
		if !matched[key] {
			g.Errorf("stale rawpath dir allowance %q (%s): no finding matches it any more; delete its file", key, reason)
		}
	}
}

// The directory-derivation scanner on the pre-fix shapes of #5570 (copied from
// server/wire_audit.go and internal/restorejournal/journal.go before commit
// 67edf5a4e) and their fixed forms.
func TestRawPathDirDerivationScanner(t *testing.T) {
	preFixWitness := `package p
func wireAudit(cfg *config.Config, coreService *core.Service) error {
	if cfg.Storage.Type == "local" || cfg.Storage.Type == "sqlite" {
		dbPath := cfg.Storage.Database.Path
		if dbPath == "" {
			dbPath = "./secrets.db"
		}
		coreService.SetAuditHighWaterWitnessPath(auditverify.WitnessPath(dbPath))
	}
	return nil
}`
	preFixJournalDir := `package p
func Dir(cfg *config.Config) (string, error) {
	var dir string
	switch {
	case cfg.Storage.Type == "local" || cfg.Storage.Type == "sqlite":
		dbPath := cfg.Storage.Database.Path
		if dbPath == "" {
			dbPath = "./secrets.db"
		}
		dir = filepath.Dir(dbPath)
	case IsPostgres(cfg):
		dir = filepath.Dir(specs[0].Path)
	}
	return dir, nil
}`
	directDir := `package p
func where(cfg *config.Config) string { return filepath.Dir(cfg.Storage.Database.Path) }`
	helperDir := `package p
func where(cfg *config.Config) (string, error) { return restorejournal.Dir(cfg.Storage.Database.Path) }
func witness(cfg *config.Config) string { return journalPath(cfg.Storage.Database.Path) }`
	fixedWitness := `package p
func auditHighWaterWitnessPathFor(dbPath string) string {
	if dbPath == "" {
		dbPath = "./secrets.db"
	}
	if file, isRealFile := sqlitepath.DatabaseFile(dbPath); isRealFile {
		dbPath = file
	}
	return auditverify.WitnessPath(dbPath)
}
func wireAudit(cfg *config.Config, coreService *core.Service) {
	coreService.SetAuditHighWaterWitnessPath(auditHighWaterWitnessPathFor(cfg.Storage.Database.Path))
}`
	fixedJournalDir := `package p
func Dir(cfg *config.Config) (string, error) {
	dbPath := cfg.Storage.Database.Path
	if file, isRealFile := sqlitepath.DatabaseFile(dbPath); isRealFile {
		dbPath = file
	}
	return filepath.Dir(dbPath), nil
}`
	unrelated := `package p
func keyDir(specs []keyfiles.Spec) string { return filepath.Dir(specs[0].Path) }
func show(cfg *config.Config) string      { return filepath.Base(cfg.Storage.Database.Path) }`

	for name, c := range map[string]struct {
		src  string
		want []string // sinks, in source order
	}{
		"pre-fix witness (wire_audit.go)":  {preFixWitness, []string{"auditverify.WitnessPath"}},
		"pre-fix journal Dir (journal.go)": {preFixJournalDir, []string{"filepath.Dir"}},
		"filepath.Dir of the selector":     {directDir, []string{"filepath.Dir"}},
		"*Dir and *Path helpers":           {helperDir, []string{"restorejournal.Dir", "journalPath"}},
		"fixed witness (post-#5570)":       {fixedWitness, nil},
		"fixed journal Dir (post-#5570)":   {fixedJournalDir, nil},
		"unrelated Dir and display-only":   {unrelated, nil},
	} {
		var got []string
		for _, f := range scanRawPathSourceWith(t, "p.go", c.src, scanRawPathDirDerivations) {
			got = append(got, f.Sink)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: sinks %q, want %q", name, got, c.want)
		}
		// The file-operation guard must not see a directory derivation.
		if fileOps := scanRawPathSource(t, "p.go", c.src); len(fileOps) != 0 {
			t.Errorf("%s: the file-operation guard reported %+v", name, fileOps)
		}
	}
}
