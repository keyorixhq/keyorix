package dynamic

// contain_call_sites_guard_test.go — every place internal/dynamic or internal/rotation
// hands bytes to a third-party database client (the code that parses a reply from an
// operator-configured, so possibly hostile, target) must sit behind the containment
// wrapper that turns a client-library panic into ErrEngineClientPanic: dynamic.Contain
// (applied by New) for engines, rotation.containExecutor (applied by NewManager) for
// rotation executors.
//
// Three checks:
//  1. Inventory: every non-test file that references a client entry point is listed in
//     testdata/contain_call_sites.tsv with the wrapper that covers it and a reason, and
//     every listed file still has such a site. A new driver call in an unlisted file, or
//     a stale entry, fails.
//  2. Wiring: newEngine is only called from New, and New calls Contain; the only writes
//     to Manager.execs go through containExecutor in NewManager; nothing outside the two
//     packages builds an engine or an executor by composite literal (a literal skips the
//     factory and so the wrapper).
//  3. Calibration: both checks fire on planted sources (no production file is edited).
//
// Recognised idioms, all resolved by import path so an alias does not hide them: ANY
// reference (a call or a function value) to a name in clientEntryPoints through an
// import of the listed package, and a dot import of one. The name list was taken from
// the exported functions of those packages that dial a server or wrap an already
// dialled connection; extend it when a client library grows another.
//
// What this does NOT cover: a client call in a package other than the two scanned (the
// storage layer opens operator-trusted databases and is out of scope), a connect
// reached through reflection or an interface value built elsewhere, and whether the
// wrapper itself recovers (contain_test.go, contained_panic_sites_test.go and the
// hostile_*_test.go matrices cover that). The wrapper recovers around a whole
// Issue/Revoke/Renew/Rotate call, not around each library call: a panic in this
// package's own code on those paths is contained too, and reported with the same typed
// error and a logged stack.

import (
	"bufio"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// clientEntryPoints: import path -> exported names that open or wrap a connection.
var clientEntryPoints = func() map[string]map[string]bool {
	m := map[string]map[string]bool{
		"database/sql":                         {"Open": true, "OpenDB": true},
		"github.com/go-sql-driver/mysql":       {"NewConnector": true},
		"go.mongodb.org/mongo-driver/v2/mongo": {"Connect": true},
		"github.com/redis/go-redis/v9": {
			"NewClient": true, "NewFailoverClient": true, "NewClusterClient": true,
			"NewUniversalClient": true, "NewRing": true, "NewSentinelClient": true,
		},
	}
	for p := range pgxImportPaths {
		m[p] = pgxConnectFuncs
	}
	return m
}()

// clientPackageNames: the package name each entry-point import path declares, for
// imports without an explicit alias (the last path element is not it for versioned paths).
var clientPackageNames = map[string]string{
	"database/sql":                         "sql",
	"github.com/go-sql-driver/mysql":       "mysql",
	"go.mongodb.org/mongo-driver/v2/mongo": "mongo",
	"github.com/redis/go-redis/v9":         "redis",
	"github.com/jackc/pgx/v5":              "pgx",
	"github.com/jackc/pgx/v5/pgconn":       "pgconn",
	"github.com/jackc/pgx/v5/pgxpool":      "pgxpool",
	"github.com/jackc/pgx/v5/stdlib":       "stdlib",
	"github.com/jackc/pgx/v5/pgproto3":     "pgproto3",
}

// containClientSites returns, per file name, the client entry points the file references.
func containClientSites(t testing.TB, src map[string]string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	fset := token.NewFileSet()
	for _, name := range slices.Sorted(maps.Keys(src)) {
		f, err := parser.ParseFile(fset, name, src[name], 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		local := map[string]string{}
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if clientEntryPoints[path] == nil {
				continue
			}
			n := clientPackageNames[path]
			if imp.Name != nil {
				n = imp.Name.Name
			}
			if n == "." {
				out[name] = append(out[name], ". import of "+path)
				continue
			}
			local[n] = path
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if se, ok := n.(*ast.SelectorExpr); ok {
				if id, ok := se.X.(*ast.Ident); ok && clientEntryPoints[local[id.Name]][se.Sel.Name] {
					out[name] = append(out[name], id.Name+"."+se.Sel.Name)
				}
			}
			return true
		})
	}
	return out
}

// containWiringProblems checks the factory wiring over src (file name -> source) of the
// dynamic and rotation packages and of the code that consumes them.
func containWiringProblems(t testing.TB, dynamicSrc, rotationSrc, otherSrc map[string]string) []string {
	t.Helper()
	var problems []string
	fset := token.NewFileSet()
	parse := func(src map[string]string, fn func(name string, f *ast.File)) {
		for _, name := range slices.Sorted(maps.Keys(src)) {
			f, err := parser.ParseFile(fset, name, src[name], parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("parse %s: %v", name, err)
			}
			fn(name, f)
		}
	}
	callsTo := func(d *ast.FuncDecl, callee string) (n int) {
		ast.Inspect(d, func(x ast.Node) bool {
			if c, ok := x.(*ast.CallExpr); ok {
				if id, ok := c.Fun.(*ast.Ident); ok && id.Name == callee {
					n++
				}
			}
			return true
		})
		return n
	}

	newCallsContain := false
	parse(dynamicSrc, func(name string, f *ast.File) {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			if fd.Name.Name == "New" && fd.Recv == nil && callsTo(fd, "Contain") > 0 {
				newCallsContain = true
			}
			if callsTo(fd, "newEngine") > 0 && !(fd.Name.Name == "New" && fd.Recv == nil) {
				problems = append(problems, name+": "+fd.Name.Name+" calls newEngine; only New may (it applies Contain)")
			}
		}
	})
	if !newCallsContain {
		problems = append(problems, "dynamic.New no longer calls Contain")
	}

	managerWritesContained := false
	parse(rotationSrc, func(name string, f *ast.File) {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			inNewManager := fd.Name.Name == "NewManager" && fd.Recv == nil
			ast.Inspect(fd, func(x ast.Node) bool {
				switch v := x.(type) {
				case *ast.AssignStmt:
					for i, lhs := range v.Lhs {
						ix, ok := lhs.(*ast.IndexExpr)
						if !ok {
							continue
						}
						if se, ok := ix.X.(*ast.SelectorExpr); !ok || se.Sel.Name != "execs" {
							continue
						}
						viaContain := false
						if i < len(v.Rhs) {
							if c, ok := v.Rhs[i].(*ast.CallExpr); ok {
								if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "containExecutor" {
									viaContain = true
								}
							}
						}
						if !inNewManager || !viaContain {
							problems = append(problems, name+": "+fd.Name.Name+" writes Manager.execs without containExecutor in NewManager")
						} else {
							managerWritesContained = true
						}
					}
				case *ast.CompositeLit:
					if id, ok := v.Type.(*ast.Ident); ok && id.Name == "Manager" && !inNewManager {
						problems = append(problems, name+": "+fd.Name.Name+" builds a Manager by composite literal; use NewManager")
					}
				}
				return true
			})
		}
	})
	if !managerWritesContained {
		problems = append(problems, "NewManager no longer stores executors through containExecutor")
	}

	parse(otherSrc, func(name string, f *ast.File) {
		local := map[string]string{}
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			var pkg, suffix string
			switch path {
			case "github.com/keyorixhq/keyorix/internal/dynamic":
				pkg, suffix = "dynamic", "Engine"
			case "github.com/keyorixhq/keyorix/internal/rotation":
				pkg, suffix = "rotation", "Executor"
			default:
				continue
			}
			if imp.Name != nil {
				pkg = imp.Name.Name
			}
			local[pkg] = suffix
		}
		ast.Inspect(f, func(x ast.Node) bool {
			lit, ok := x.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if se, ok := lit.Type.(*ast.SelectorExpr); ok {
				if id, ok := se.X.(*ast.Ident); ok && local[id.Name] != "" && strings.HasSuffix(se.Sel.Name, local[id.Name]) {
					problems = append(problems, name+": composite literal of "+id.Name+"."+se.Sel.Name+" skips the containment factory")
				}
			}
			return true
		})
	})
	return problems
}

// readGoSources returns the non-test, non-generated .go files directly in dir
// (file name relative to base -> source).
func readGoSources(t testing.TB, base, dir string, recursive bool) map[string]string {
	t.Helper()
	src := map[string]string{}
	root := filepath.Join(base, dir)
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && (!recursive || d.Name() == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(base, p)
		src[filepath.ToSlash(rel)] = string(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return src
}

type containSiteEntry struct{ Wrapper, Reason string }

func readContainSiteAllowlist(t testing.TB, path string) map[string]containSiteEntry {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	out := map[string]containSiteEntry{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) != 3 || strings.TrimSpace(cols[0]) == "" || strings.TrimSpace(cols[1]) == "" || strings.TrimSpace(cols[2]) == "" {
			t.Fatalf("%s: want 3 non-empty tab-separated columns (file, wrapper, reason), got %q", path, line)
		}
		if _, dup := out[cols[0]]; dup {
			t.Fatalf("%s: duplicate entry for %s", path, cols[0])
		}
		out[cols[0]] = containSiteEntry{Wrapper: cols[1], Reason: cols[2]}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestEveryDBClientCallSiteIsBehindContainment(t *testing.T) {
	const base = ".." // internal/
	src := readGoSources(t, base, "dynamic", false)
	maps.Copy(src, readGoSources(t, base, "rotation", false))
	got := containClientSites(t, src)
	allow := readContainSiteAllowlist(t, filepath.Join("testdata", "contain_call_sites.tsv"))

	if len(got) == 0 {
		t.Fatal("found no client call site in internal/dynamic or internal/rotation: the guard no longer " +
			"recognises the idioms the backends use, or they moved; a guard that sees nothing proves nothing")
	}
	for _, file := range slices.Sorted(maps.Keys(got)) {
		e, ok := allow[file]
		if !ok {
			t.Errorf("%s references %v but is not in testdata/contain_call_sites.tsv: route the call through an engine "+
				"returned by dynamic.New or an executor registered by rotation.NewManager, then list the file with the "+
				"wrapper that covers it and a reason", file, got[file])
			continue
		}
		if e.Wrapper != "dynamic.Contain" && e.Wrapper != "rotation.containExecutor" {
			t.Errorf("%s: wrapper %q must be dynamic.Contain or rotation.containExecutor", file, e.Wrapper)
		}
	}
	for _, file := range slices.Sorted(maps.Keys(allow)) {
		if len(got[file]) == 0 {
			t.Errorf("testdata/contain_call_sites.tsv lists %s but it has no client call site any more: remove the entry", file)
		}
	}

	other := readGoSources(t, base, "core", true)
	maps.Copy(other, readGoSources(t, base, filepath.Join("..", "server"), true))
	if len(other) == 0 {
		t.Fatal("read no consumer sources: the guard's relative paths are wrong")
	}
	dyn := readGoSources(t, base, "dynamic", false)
	rot := readGoSources(t, base, "rotation", false)
	for _, p := range containWiringProblems(t, dyn, rot, other) {
		t.Error(p)
	}
}

// TestContainCallSiteGuardFiresOnPlantedViolations is the red/green calibration for the
// guard above, on synthetic sources.
func TestContainCallSiteGuardFiresOnPlantedViolations(t *testing.T) {
	green := containClientSites(t, map[string]string{"ok.go": `package dynamic
import (
	"database/sql"
	"github.com/go-sql-driver/mysql"
)
func open(cfg *mysql.Config) { c, _ := mysql.NewConnector(cfg); sql.OpenDB(c) }
func parseOnly() { _, _ = mysql.ParseDSN("") }`})
	if len(green["ok.go"]) != 2 {
		t.Fatalf("GREEN: want the 2 entry points of open (not ParseDSN), got %v", green)
	}

	red := containClientSites(t, map[string]string{
		"redis.go":   "package x\nimport \"github.com/redis/go-redis/v9\"\nfunc f() { _ = redis.NewClient(nil) }",
		"mongo.go":   "package x\nimport m \"go.mongodb.org/mongo-driver/v2/mongo\"\nfunc f() { _, _ = m.Connect() }",
		"pgx.go":     "package x\nimport \"github.com/jackc/pgx/v5\"\nfunc f() { g := pgx.ConnectConfig; _ = g }",
		"pool.go":    "package x\nimport \"github.com/jackc/pgx/v5/pgxpool\"\nfunc f() { _, _ = pgxpool.New(nil, \"\") }",
		"sqlopen.go": "package x\nimport \"database/sql\"\nfunc f() { _, _ = sql.Open(\"x\", \"\") }",
		"dot.go":     "package x\nimport . \"github.com/redis/go-redis/v9\"\nfunc f() {}",
	})
	for _, file := range []string{"redis.go", "mongo.go", "pgx.go", "pool.go", "sqlopen.go", "dot.go"} {
		if len(red[file]) != 1 {
			t.Errorf("RED: %s must read as one client call site, got %v", file, red[file])
		}
	}

	const (
		goodDyn = "package dynamic\nfunc New() { _ = Contain(newEngine()) }\nfunc newEngine() {}"
		goodRot = "package rotation\ntype Manager struct{ execs map[string]int }\nfunc NewManager() *Manager { m := &Manager{}; m.execs[\"a\"] = containExecutor(1); return m }"
	)
	good := map[string]string{"engine.go": goodDyn}
	if p := containWiringProblems(t, good, map[string]string{"rotation.go": goodRot}, nil); len(p) != 0 {
		t.Fatalf("GREEN: the real wiring shape must be accepted, got %v", p)
	}

	cases := map[string]struct {
		dyn, rot, other string
		want            string
	}{
		"newEngine called elsewhere": {
			dyn:  goodDyn + "\nfunc Sneak() { _ = newEngine() }",
			rot:  goodRot,
			want: "calls newEngine; only New may",
		},
		"New forgets Contain": {
			dyn:  "package dynamic\nfunc New() { _ = newEngine() }\nfunc newEngine() {}",
			rot:  goodRot,
			want: "dynamic.New no longer calls Contain",
		},
		"execs written raw": {
			dyn:  goodDyn,
			rot:  goodRot + "\nfunc (m *Manager) Add(e int) { m.execs[\"b\"] = e }",
			want: "writes Manager.execs without containExecutor",
		},
		"NewManager stores raw": {
			dyn:  goodDyn,
			rot:  "package rotation\ntype Manager struct{ execs map[string]int }\nfunc NewManager() *Manager { m := &Manager{}; m.execs[\"a\"] = 1; return m }",
			want: "writes Manager.execs without containExecutor",
		},
		"Manager literal elsewhere": {
			dyn:  goodDyn,
			rot:  goodRot + "\nfunc other() *Manager { return &Manager{} }",
			want: "builds a Manager by composite literal",
		},
		"engine literal in a consumer": {
			dyn: goodDyn, rot: goodRot,
			other: "package core\nimport \"github.com/keyorixhq/keyorix/internal/dynamic\"\nvar e = &dynamic.PostgresEngine{}",
			want:  "composite literal of dynamic.PostgresEngine",
		},
		"executor literal in a consumer": {
			dyn: goodDyn, rot: goodRot,
			other: "package server\nimport r \"github.com/keyorixhq/keyorix/internal/rotation\"\nvar e = r.MySQLExecutor{}",
			want:  "composite literal of r.MySQLExecutor",
		},
	}
	for name, c := range cases {
		other := map[string]string{}
		if c.other != "" {
			other["consumer.go"] = c.other
		}
		probs := containWiringProblems(t, map[string]string{"engine.go": c.dyn}, map[string]string{"rotation.go": c.rot}, other)
		found := false
		for _, p := range probs {
			found = found || strings.Contains(p, c.want)
		}
		if !found {
			t.Errorf("RED %s: want a problem containing %q, got %v", name, c.want, probs)
		}
	}
}
