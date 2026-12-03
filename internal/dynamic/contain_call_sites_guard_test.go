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
//  2. Wiring, in the packages and in every consumer of them:
//     - dynamic: newEngine is only called from New, and New calls Contain; a composite
//     literal, new() or zero-value var of a concrete engine type appears only in
//     newEngine and in the registerCloudEngine constructors.
//     - rotation: the only writes to Manager.execs (an index write, a whole-map
//     assignment or a composite-literal field) are the containExecutor store in
//     NewManager and the make() that creates the map.
//     - consumers: every non-test .go file of the main module (nested modules such as
//     cli/ and operator/ excluded) that imports internal/dynamic or internal/rotation
//     is scanned, found by its imports, not from a fixed directory list. It must not
//     name a concrete engine or executor type (so no literal, new(), var, pointer or
//     alias of one), must not dot-import either package, and may reference an exported
//     function that returns a raw engine or executor (rotation.New*Executor,
//     rotation.LookupCloudExecutor, or any later one: the set is derived from the
//     package's result types) only inside a function that also calls
//     rotation.NewManager, which wraps them. dynamic has no such allowance: dynamic.New
//     and dynamic.Contain are its only exported ways to an engine.
//  3. Calibration: every check fires on planted sources (no production file is edited),
//     including the five bypass shapes found in review of the first version, and the
//     real server wiring shape stays accepted.
//
// Recognised idioms, all resolved by import path so an alias does not hide them: ANY
// reference (a call or a function value) to a name in clientEntryPoints through an
// import of the listed package, and a dot import of one. The name list was taken from
// the exported functions of those packages that dial a server or wrap an already
// dialled connection; extend it when a client library grows another. A concrete type
// is an exported struct type whose name ends in Engine or Executor, read from the two
// packages' own sources.
//
// What this does NOT cover: a client call in a package other than the two scanned (the
// storage layer opens operator-trusted databases and is out of scope), a connect
// reached through reflection or an interface value built elsewhere, and whether the
// wrapper itself recovers (contain_test.go, contained_panic_sites_test.go and the
// hostile_*_test.go matrices cover that). The wrapper recovers around a whole
// Issue/Revoke/Renew/Rotate call, not around each library call: a panic in this
// package's own code on those paths is contained too, and reported with the same typed
// error and a logged stack. Also not covered: a consumer function that calls a raw
// rotation constructor AND rotation.NewManager but uses the raw value itself instead of
// handing it to NewManager (the check is per function, not a data-flow one); Manager.execs
// passed to a function that writes it (maps.Copy) or aliased before a write; New
// returning a raw engine on one branch while calling Contain on another (the check is
// that New calls Contain, not that every return is wrapped); and the cloud engines and executors (awssts, azure, gcp, kubernetes,
// rotation/awsiam, azure_sdk, gcpsa), whose SDK entry points are not in
// clientEntryPoints. They are wrapped by the same factories, and the wiring checks above
// do cover them, but the inventory does not list their files.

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

	// surface derives, from a package's own sources, the concrete (uncontained) types and
	// the exported functions that hand one out (or hand out the engine/executor
	// interface), so a constructor added later is covered without editing this list.
	surface := func(src map[string]string, ifaces, safe map[string]bool) (concrete, raw map[string]bool) {
		concrete, raw = map[string]bool{}, map[string]bool{}
		var funcs []*ast.FuncDecl
		parse(src, func(_ string, f *ast.File) {
			for _, d := range f.Decls {
				switch v := d.(type) {
				case *ast.GenDecl:
					for _, s := range v.Specs {
						ts, ok := s.(*ast.TypeSpec)
						if !ok || !ts.Name.IsExported() {
							continue
						}
						if _, isStruct := ts.Type.(*ast.StructType); isStruct &&
							(strings.HasSuffix(ts.Name.Name, "Engine") || strings.HasSuffix(ts.Name.Name, "Executor")) {
							concrete[ts.Name.Name] = true
						}
					}
				case *ast.FuncDecl:
					if v.Recv == nil && v.Name.IsExported() && !safe[v.Name.Name] {
						funcs = append(funcs, v)
					}
				}
			}
		})
		for _, fd := range funcs {
			if fd.Type.Results == nil {
				continue
			}
			for _, r := range fd.Type.Results.List {
				t := r.Type
				if st, ok := t.(*ast.StarExpr); ok {
					t = st.X
				}
				if id, ok := t.(*ast.Ident); ok && (concrete[id.Name] || ifaces[id.Name]) {
					raw[fd.Name.Name] = true
				}
			}
		}
		return concrete, raw
	}
	dynConcrete, dynRaw := surface(dynamicSrc,
		map[string]bool{"CredentialEngine": true}, map[string]bool{"New": true, "Contain": true})
	rotConcrete, rotRaw := surface(rotationSrc,
		map[string]bool{"Executor": true, "GeneratingExecutor": true}, nil)
	if len(dynConcrete) == 0 || len(rotConcrete) == 0 {
		problems = append(problems, "found no concrete engine or executor type in internal/dynamic or internal/rotation: "+
			"the guard no longer recognises their naming, and a guard that sees nothing proves nothing")
	}

	newCallsContain := false
	parse(dynamicSrc, func(name string, f *ast.File) {
		// The only places a concrete engine may be built: newEngine, and the
		// constructors handed to registerCloudEngine (New applies Contain to both).
		var allowed [][2]token.Pos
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
			if fd.Name.Name == "newEngine" && fd.Recv == nil {
				allowed = append(allowed, [2]token.Pos{fd.Pos(), fd.End()})
			}
		}
		ast.Inspect(f, func(x ast.Node) bool {
			if c, ok := x.(*ast.CallExpr); ok {
				if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "registerCloudEngine" {
					for _, a := range c.Args {
						if fl, ok := a.(*ast.FuncLit); ok {
							allowed = append(allowed, [2]token.Pos{fl.Pos(), fl.End()})
						}
					}
				}
			}
			return true
		})
		ast.Inspect(f, func(x ast.Node) bool {
			var id *ast.Ident
			what := ""
			switch v := x.(type) {
			case *ast.CompositeLit:
				id, _ = v.Type.(*ast.Ident)
				what = "composite literal"
			case *ast.CallExpr:
				if fn, ok := v.Fun.(*ast.Ident); ok && fn.Name == "new" && len(v.Args) == 1 {
					id, _ = v.Args[0].(*ast.Ident)
					what = "new()"
				}
			case *ast.ValueSpec:
				id, _ = v.Type.(*ast.Ident)
				what = "zero-value var"
			}
			if id == nil || !dynConcrete[id.Name] {
				return true
			}
			for _, r := range allowed {
				if x.Pos() >= r[0] && x.End() <= r[1] {
					return true
				}
			}
			problems = append(problems, name+": "+what+" of "+id.Name+" outside newEngine and the registerCloudEngine constructors skips dynamic.New (and so Contain)")
			return true
		})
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
						// m.execs = ... and m.execs[k] = ... are both writes to the map.
						base, indexed := lhs, false
						for {
							if p, ok := base.(*ast.ParenExpr); ok {
								base = p.X
							} else if ix, ok := base.(*ast.IndexExpr); ok {
								base, indexed = ix.X, true
							} else {
								break
							}
						}
						if se, ok := base.(*ast.SelectorExpr); !ok || se.Sel.Name != "execs" {
							continue
						}
						viaContain := false
						if i < len(v.Rhs) {
							if c, ok := v.Rhs[i].(*ast.CallExpr); ok && isIdentCall(c, "containExecutor") {
								viaContain = true
							}
						}
						if !inNewManager || !indexed || !viaContain {
							problems = append(problems, name+": "+fd.Name.Name+" writes Manager.execs without containExecutor in NewManager")
						} else {
							managerWritesContained = true
						}
					}
				case *ast.CompositeLit:
					if id, ok := v.Type.(*ast.Ident); ok && id.Name == "Manager" {
						if !inNewManager {
							problems = append(problems, name+": "+fd.Name.Name+" builds a Manager by composite literal; use NewManager")
							break
						}
						// In NewManager the literal may only create the (empty) map.
						for _, el := range v.Elts {
							kv, ok := el.(*ast.KeyValueExpr)
							if !ok {
								continue
							}
							if k, ok := kv.Key.(*ast.Ident); !ok || k.Name != "execs" {
								continue
							}
							if c, ok := kv.Value.(*ast.CallExpr); !ok || !isIdentCall(c, "make") {
								problems = append(problems, name+": "+fd.Name.Name+" writes Manager.execs without containExecutor in NewManager (a literal field must be make(...))")
							}
						}
					}
				}
				return true
			})
		}
	})
	if !managerWritesContained {
		problems = append(problems, "NewManager no longer stores executors through containExecutor")
	}

	concrete := map[string]map[string]bool{"dynamic": dynConcrete, "rotation": rotConcrete}
	raw := map[string]map[string]bool{"dynamic": dynRaw, "rotation": rotRaw}
	parse(otherSrc, func(name string, f *ast.File) {
		local := map[string]string{} // local import name -> "dynamic" | "rotation"
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			var pkg string
			switch path {
			case dynamicImportPath:
				pkg = "dynamic"
			case rotationImportPath:
				pkg = "rotation"
			default:
				continue
			}
			n := pkg
			if imp.Name != nil {
				n = imp.Name.Name
			}
			switch n {
			case ".":
				problems = append(problems, name+": dot import of "+path+" hides every reference to its engines and executors")
			case "_":
			default:
				local[n] = pkg
			}
		}
		if len(local) == 0 {
			return
		}
		for _, d := range f.Decls {
			// A raw rotation constructor is fine in a function that registers executors
			// through rotation.NewManager (which wraps them); nowhere else.
			wiresManager := false
			ast.Inspect(d, func(x ast.Node) bool {
				if se, ok := x.(*ast.SelectorExpr); ok {
					if id, ok := se.X.(*ast.Ident); ok && local[id.Name] == "rotation" && se.Sel.Name == "NewManager" {
						_, isFunc := d.(*ast.FuncDecl)
						wiresManager = isFunc
					}
				}
				return true
			})
			ast.Inspect(d, func(x ast.Node) bool {
				se, ok := x.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				id, ok := se.X.(*ast.Ident)
				if !ok || local[id.Name] == "" {
					return true
				}
				pkg, ref := local[id.Name], id.Name+"."+se.Sel.Name
				switch {
				case concrete[pkg][se.Sel.Name]:
					problems = append(problems, name+": references concrete type "+ref+" (a literal, new(), var or alias of it skips the containment factory)")
				case raw[pkg][se.Sel.Name] && !(pkg == "rotation" && wiresManager):
					problems = append(problems, name+": "+ref+" hands out an uncontained "+pkg+" value outside a function that registers executors through rotation.NewManager")
				}
				return true
			})
		}
	})
	return problems
}

const (
	dynamicImportPath  = "github.com/keyorixhq/keyorix/internal/dynamic"
	rotationImportPath = "github.com/keyorixhq/keyorix/internal/rotation"
)

func isIdentCall(c *ast.CallExpr, name string) bool {
	id, ok := c.Fun.(*ast.Ident)
	return ok && id.Name == name
}

// wantedContainWrapper is the wrapper that must cover a file under internal/<dir>/.
func wantedContainWrapper(file string) string {
	switch {
	case strings.HasPrefix(file, "dynamic/"):
		return "dynamic.Contain"
	case strings.HasPrefix(file, "rotation/"):
		return "rotation.containExecutor"
	}
	return ""
}

// readConsumerSources returns every non-test .go file of the main module under root that
// imports internal/dynamic or internal/rotation, except the two packages themselves
// (file name relative to root -> source). Nested modules (cli/, operator/), testdata,
// vendored and hidden directories are skipped.
func readConsumerSources(t testing.TB, root string) map[string]string {
	t.Helper()
	src := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if p == root {
				return nil
			}
			if n := d.Name(); strings.HasPrefix(n, ".") || n == "testdata" || n == "node_modules" || n == "vendor" ||
				rel == "internal/dynamic" || rel == "internal/rotation" {
				return filepath.SkipDir
			}
			if _, statErr := os.Stat(filepath.Join(p, "go.mod")); statErr == nil {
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
		s := string(b)
		if strings.Contains(s, `"`+dynamicImportPath+`"`) || strings.Contains(s, `"`+rotationImportPath+`"`) {
			src[rel] = s
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return src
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
		if want := wantedContainWrapper(file); e.Wrapper != want {
			t.Errorf("%s: wrapper %q must be %q (the wrapper of the package the file is in)", file, e.Wrapper, want)
		}
	}
	for _, file := range slices.Sorted(maps.Keys(allow)) {
		if len(got[file]) == 0 {
			t.Errorf("testdata/contain_call_sites.tsv lists %s but it has no client call site any more: remove the entry", file)
		}
	}

	other := readConsumerSources(t, filepath.Join(base, ".."))
	// The real wiring is the GREEN case the scan must keep seeing: if it vanished from the
	// consumer set, the importer discovery is broken (or the wiring moved) and nothing
	// would prove the raw-constructor rule accepts it.
	if _, ok := other["server/wire_backend_rotation.go"]; !ok {
		t.Fatalf("consumer scan did not find server/wire_backend_rotation.go (found %d files): "+
			"the importer discovery is broken or the rotation wiring moved", len(other))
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
		goodDyn = "package dynamic\n" +
			"type CredentialEngine interface{}\ntype PostgresEngine struct{}\ntype GCPEngine struct{}\n" +
			"func New() { _ = Contain(newEngine()) }\n" +
			"func newEngine() { _ = &PostgresEngine{} }\n" +
			"func init() { registerCloudEngine(\"gcp\", func() (CredentialEngine, error) { return &GCPEngine{}, nil }) }"
		goodRot = "package rotation\n" +
			"type Executor interface{}\ntype MySQLExecutor struct{}\ntype Manager struct{ execs map[string]int }\n" +
			"func NewMySQLExecutor() *MySQLExecutor { return &MySQLExecutor{} }\n" +
			"func LookupCloudExecutor() (Executor, bool) { return nil, false }\n" +
			"func NewManager() *Manager { m := &Manager{execs: make(map[string]int)}; m.execs[\"a\"] = containExecutor(1); return m }"
		rotImport = "import r \"github.com/keyorixhq/keyorix/internal/rotation\"\n"
		dynImport = "import \"github.com/keyorixhq/keyorix/internal/dynamic\"\n"
	)
	// The real server wiring shape: raw constructors appended to a slice that one function
	// hands to NewManager, and the factory for engines.
	goodConsumer := map[string]string{
		"server/wire_backend_rotation.go": "package server\n" + rotImport +
			"func wire() { var execs []r.Executor; execs = append(execs, r.NewMySQLExecutor()); if e, ok := r.LookupCloudExecutor(); ok { execs = append(execs, e) }; _ = r.NewManager(execs) }",
		"server/wire_dynamic_secrets.go": "package server\n" + dynImport + "func wire() { _ = dynamic.New() }",
	}
	good := map[string]string{"engine.go": goodDyn}
	if p := containWiringProblems(t, good, map[string]string{"rotation.go": goodRot}, goodConsumer); len(p) != 0 {
		t.Fatalf("GREEN: the real wiring shape must be accepted, got %v", p)
	}
	for file, want := range map[string]string{
		"dynamic/x.go": "dynamic.Contain", "rotation/x.go": "rotation.containExecutor", "other/x.go": "",
	} {
		if got := wantedContainWrapper(file); got != want {
			t.Errorf("wantedContainWrapper(%s) = %q, want %q", file, got, want)
		}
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
			other: "package core\n" + dynImport + "var e = &dynamic.PostgresEngine{}",
			want:  "concrete type dynamic.PostgresEngine",
		},
		"executor literal in a consumer": {
			dyn: goodDyn, rot: goodRot,
			other: "package server\n" + rotImport + "var e = r.MySQLExecutor{}",
			want:  "concrete type r.MySQLExecutor",
		},
		// The five bypass shapes the first version of this guard accepted (review of #5023).
		"probe 1: raw constructor used directly": {
			dyn: goodDyn, rot: goodRot,
			other: "package server\n" + rotImport + "func f() { _ = r.NewMySQLExecutor().Rotate() }",
			want:  "r.NewMySQLExecutor hands out an uncontained rotation value",
		},
		"probe 2: new() of a concrete engine": {
			dyn: goodDyn, rot: goodRot,
			other: "package core\n" + dynImport + "var e = new(dynamic.PostgresEngine)",
			want:  "concrete type dynamic.PostgresEngine",
		},
		"probe 3: zero-value var of a concrete engine": {
			dyn: goodDyn, rot: goodRot,
			other: "package core\n" + dynImport + "func f() { var e dynamic.PostgresEngine; _ = e.Issue() }",
			want:  "concrete type dynamic.PostgresEngine",
		},
		"probe 4: whole-map execs write": {
			dyn:  goodDyn,
			rot:  goodRot + "\nfunc (m *Manager) Swap(e int) { m.execs = map[string]int{\"b\": e} }",
			want: "writes Manager.execs without containExecutor",
		},
		"probe 5: engine literal in another dynamic function": {
			dyn:  goodDyn + "\nfunc other() { _ = &PostgresEngine{} }",
			rot:  goodRot,
			want: "composite literal of PostgresEngine outside newEngine",
		},
		"engine new() in another dynamic function": {
			dyn:  goodDyn + "\nfunc other() { _ = new(PostgresEngine) }",
			rot:  goodRot,
			want: "new() of PostgresEngine outside newEngine",
		},
		"engine zero-value var in another dynamic function": {
			dyn:  goodDyn + "\nfunc other() { var e PostgresEngine; _ = e }",
			rot:  goodRot,
			want: "zero-value var of PostgresEngine outside newEngine",
		},
		"raw cloud executor lookup outside NewManager wiring": {
			dyn: goodDyn, rot: goodRot,
			other: "package core\n" + rotImport + "func f() { e, _ := r.LookupCloudExecutor(); _ = e }",
			want:  "r.LookupCloudExecutor hands out an uncontained rotation value",
		},
		"raw constructor in a package-level var": {
			dyn: goodDyn, rot: goodRot,
			other: "package server\n" + rotImport + "var e = r.NewMySQLExecutor()",
			want:  "r.NewMySQLExecutor hands out an uncontained rotation value",
		},
		"raw dynamic constructor added later": {
			dyn: goodDyn + "\nfunc NewPostgresEngine() *PostgresEngine { return nil }", rot: goodRot,
			other: "package server\n" + dynImport + "func f() { _ = dynamic.NewPostgresEngine() }",
			want:  "dynamic.NewPostgresEngine hands out an uncontained dynamic value",
		},
		"dot import of rotation": {
			dyn: goodDyn, rot: goodRot,
			other: "package server\nimport . \"github.com/keyorixhq/keyorix/internal/rotation\"\nfunc f() {}",
			want:  "dot import of",
		},
		"Manager literal field is not make": {
			dyn:  goodDyn,
			rot:  "package rotation\ntype Manager struct{ execs map[string]int }\nfunc NewManager() *Manager { return &Manager{execs: raw} }",
			want: "a literal field must be make(...)",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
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
		})
	}
}
