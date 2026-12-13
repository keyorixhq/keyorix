// pat_scope_immutable_guard_test.go — ADR-042 row 042-C5 (TEST-GUARDS-AUTHZ-1).
//
// A personal access token's restriction (scopes, project_scope,
// environment_scope, allowed_cidrs) is fixed when the token is created. There is
// no route that edits it and no core method that rewrites it: to change a
// restriction the owner revokes the token and mints a new one. That is what
// makes a restricted PAT a one-way narrowing: an edit path would let a stolen
// narrow token widen itself, or let an owner's token be rescoped without the
// create-time checks (ceiling, expiry, audit) running again.
//
// TestPATScopeIsImmutable checks three places, none by a hand-kept list:
//
//  1. Routes. Every route in server/http/router.go whose path has the segment
//     pair auth/tokens (after the Route("...") nesting is applied) uses GET,
//     POST or DELETE. PUT, PATCH, HEAD, OPTIONS, a Method/Handle/Mount
//     registration of any other verb all fail. The walk also asserts it saw the
//     token routes at all, so a router refactor that hides them is red, not green.
//  2. The storage surface core calls. Every method of internal/core/storage
//     whose name mentions PersonalAccessToken or PAT starts with Create, List,
//     Get, Count, Revoke, BulkRevoke or Touch (or is one of the exactly named
//     read-only lock methods in patReadOnlyLockMethods). An Update/Set/Save/...
//     method appearing there is the only way core could rewrite a token row through
//     a Storage.
//  3. Core code. In the core family's non-test files: a call to a
//     storage-shaped Update/Set/Save/Replace/Patch/... PAT method, and, inside a
//     function that names PersonalAccessToken, an assignment or ++/-- of
//     Scopes, ProjectScope, EnvironmentScope or AllowedCIDRs, a call of the
//     gorm column writers (Save, Updates, UpdateColumn(s)) and a string
//     literal equal to one of the four column names.
//
// What it does not see: a raw SQL string that names the columns and sits in a
// function that does not mention PersonalAccessToken; a write added inside
// internal/storage/store behind an existing Create method name (an upsert on an
// existing ID); the openapi spec (a PUT documented there without a route is the
// contract tests' job); the gRPC surface (there is no PAT service). Creation
// sites are composite literals and are not reported.
//
// It reports through guardrules.Rollout: report-only on pull requests while
// docs/guard-rollout.d/TestPATScopeIsImmutable.tsv exists
// (docs/guard-rollout-contract.md rule 2). The red proof is
// TestPATScopeGuard_RejectsAnUpdatePath, which runs the same scans over the
// fixtures in testdata/patscope and does not go through Rollout.
package guards

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

var (
	// patRowFields are the restriction fields of models.PersonalAccessToken.
	patRowFields = []string{"Scopes", "ProjectScope", "EnvironmentScope", "AllowedCIDRs"}
	// patRowColumns are the same fields as column names.
	patRowColumns = []string{"scopes", "project_scope", "environment_scope", "allowed_cidrs"}
	// patGormWriters rewrite a row (or columns of it) when called on a gorm handle.
	patGormWriters = []string{"Save", "Updates", "UpdateColumn", "UpdateColumns"}
	// patStoreVerbs are the verbs a PAT storage method may start with.
	patStoreVerbs = []string{"Create", "List", "Get", "Count", "Revoke", "BulkRevoke", "Touch"}
	// patReadOnlyLockMethods are storage methods named for tokens that do not start
	// with a patStoreVerbs verb and are still not a scope write. Matched by exact
	// name, never by prefix, so a new Lock* method has to be classified here with a
	// reason. LockPersonalAccessTokenForShare is a read: it re-reads the token row
	// inside a transaction with SELECT ... FOR SHARE on Postgres (plain First on
	// SQLite) so a concurrent revoke is serialized against creating a child token
	// (lockRowForShare in internal/storage/store/local_token_lineage_lock.go); it
	// writes no column.
	patReadOnlyLockMethods = []string{"LockPersonalAccessTokenForShare"}
	// patMutatorName is a storage-shaped method that rewrites a token.
	patMutatorName = regexp.MustCompile(`^(Update|Set|Save|Replace|Patch|Modify|Edit|Rescope|Narrow|Widen|Upsert)\w*(PersonalAccessToken|PAT)`)
	// patNameMention is a method that is about personal access tokens.
	patNameMention = regexp.MustCompile(`PersonalAccessToken|PAT`)
	// patTokenRoutes: GET list, POST create, DELETE revoke. Nothing else.
	patAllowedRouteMethods = []string{"GET", "POST", "DELETE"}
)

// patFx names a fixture file under testdata/patscope. The ".go" is appended so
// the fixture names are not bare file-name literals that the named-source-file
// guard would try to resolve in the real tree.
func patFx(base string) string { return base + ".go" }

// patRoute is one chi registration with the Route("...") nesting applied.
type patRoute struct{ method, path string }

func (r patRoute) String() string { return r.method + " " + r.path }

// patRouteVerbs maps a chi registration method to its HTTP verb; "ANY" means
// every verb (Handle, HandleFunc, Mount).
var patRouteVerbs = map[string]string{
	"Get": "GET", "Post": "POST", "Put": "PUT", "Patch": "PATCH", "Delete": "DELETE",
	"Head": "HEAD", "Options": "OPTIONS", "Connect": "CONNECT", "Trace": "TRACE",
	"Handle": "ANY", "HandleFunc": "ANY", "Mount": "ANY",
}

// patStringConsts collects the package-level string constants and variables of
// the non-test files in dir, so a Route(pathGroups, ...) prefix resolves.
//
// dir-listing-ok: lists server/http (the router's package), not internal/core's sources.
func patStringConsts(t testing.TB, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		f, perr := parser.ParseFile(fset, filepath.Join(dir, n), nil, 0)
		if perr != nil {
			t.Fatalf("parse %s: %v", n, perr)
		}
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, name := range vs.Names {
					if i < len(vs.Values) {
						if s, ok := patConstString(vs.Values[i], nil); ok {
							out[name.Name] = s
						}
					}
				}
			}
		}
	}
	return out
}

// patConstString resolves a string literal, a named constant or a "+" of those.
func patConstString(e ast.Expr, consts map[string]string) (string, bool) {
	switch e := e.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(e.Value)
		return s, err == nil
	case *ast.Ident:
		s, ok := consts[e.Name]
		return s, ok
	case *ast.ParenExpr:
		return patConstString(e.X, consts)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		l, lok := patConstString(e.X, consts)
		r, rok := patConstString(e.Y, consts)
		return l + r, lok && rok
	}
	return "", false
}

// patMethodArg resolves the verb argument of Method/MethodFunc.
func patMethodArg(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.SelectorExpr: // http.MethodPut
		return strings.ToUpper(strings.TrimPrefix(e.Sel.Name, "Method"))
	case *ast.BasicLit:
		if s, err := strconv.Unquote(e.Value); err == nil {
			return strings.ToUpper(s)
		}
	}
	return "?"
}

// scanPATRoutes returns every route registered in routerFile whose full path
// has the auth/tokens segment pair. consts resolves named prefixes. unresolved
// receives the Route prefixes it could not resolve (their bodies are still
// walked with a "<?>" placeholder, so a token route below one is still seen).
func scanPATRoutes(t testing.TB, routerFile string, consts map[string]string) (routes []patRoute, all []patRoute, unresolved []string) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, routerFile, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", routerFile, err)
	}
	var walk func(n ast.Node, prefix string)
	walk = func(n ast.Node, prefix string) {
		ast.Inspect(n, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			name := sel.Sel.Name
			switch {
			case name == "Route" && len(call.Args) == 2:
				fl, isFn := call.Args[1].(*ast.FuncLit)
				if !isFn {
					return true
				}
				p, ok := patConstString(call.Args[0], consts)
				if !ok {
					p = "<?>"
					unresolved = append(unresolved, fset.Position(call.Pos()).String())
				}
				walk(fl.Body, prefix+p)
				return false
			case patRouteVerbs[name] != "":
				p, ok := patConstString(call.Args[0], consts)
				if !ok || !strings.HasPrefix(p, "/") {
					return true
				}
				all = append(all, patRoute{patRouteVerbs[name], prefix + p})
			case (name == "Method" || name == "MethodFunc") && len(call.Args) >= 2:
				p, ok := patConstString(call.Args[1], consts)
				if !ok || !strings.HasPrefix(p, "/") {
					return true
				}
				all = append(all, patRoute{patMethodArg(call.Args[0]), prefix + p})
			}
			return true
		})
	}
	walk(f, "")
	for _, r := range all {
		if strings.Contains(r.path+"/", "/auth/tokens/") {
			routes = append(routes, r)
		}
	}
	return routes, all, unresolved
}

// patDisallowedRoutes returns the token routes whose method is not GET, POST
// or DELETE.
func patDisallowedRoutes(routes []patRoute) []string {
	var out []string
	for _, r := range routes {
		if !slices.Contains(patAllowedRouteMethods, r.method) {
			out = append(out, r.String())
		}
	}
	sort.Strings(out)
	return out
}

// scanPATStoreMethods returns every interface method named for personal access
// tokens whose first verb is not one of patStoreVerbs, as "file:Interface.Method".
func scanPATStoreMethods(t testing.TB, files []string) (bad []string, seen int) {
	t.Helper()
	fset := token.NewFileSet()
	for _, path := range files {
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, spec := range gd.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				it, ok := ts.Type.(*ast.InterfaceType)
				if !ok {
					continue
				}
				for _, m := range it.Methods.List {
					for _, name := range m.Names {
						if !patNameMention.MatchString(name.Name) {
							continue
						}
						seen++
						if !patVerbAllowed(name.Name) {
							bad = append(bad, filepath.Base(path)+":"+ts.Name.Name+"."+name.Name)
						}
					}
				}
			}
		}
	}
	sort.Strings(bad)
	return bad, seen
}

func patVerbAllowed(method string) bool {
	if slices.Contains(patReadOnlyLockMethods, method) {
		return true
	}
	for _, v := range patStoreVerbs {
		if strings.HasPrefix(method, v) {
			return true
		}
	}
	return false
}

func patFuncKey(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return fd.Name.Name
	}
	typ := fd.Recv.List[0].Type
	if star, ok := typ.(*ast.StarExpr); ok {
		typ = star.X
	}
	if id, ok := typ.(*ast.Ident); ok {
		return id.Name + "." + fd.Name.Name
	}
	return fd.Name.Name
}

// scanPATCoreWrites returns the sites in files (non-test Go files) that could
// rewrite an existing token row, as "key:Func|what". rel maps a path to its key.
func scanPATCoreWrites(t testing.TB, files []string, rel func(string) string) []string {
	t.Helper()
	seen := map[string]bool{}
	fset := token.NewFileSet()
	for _, path := range files {
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			site := rel(path) + ":" + patFuncKey(fd) + "|"
			mentionsPAT := false
			ast.Inspect(fd, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.Ident:
					mentionsPAT = mentionsPAT || strings.Contains(n.Name, "PersonalAccessToken")
				case *ast.SelectorExpr:
					mentionsPAT = mentionsPAT || strings.Contains(n.Sel.Name, "PersonalAccessToken")
				}
				return true
			})
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.CallExpr:
					sel, ok := n.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					if patMutatorName.MatchString(sel.Sel.Name) {
						seen[site+"call "+sel.Sel.Name] = true
					}
					if mentionsPAT && slices.Contains(patGormWriters, sel.Sel.Name) {
						seen[site+"call "+sel.Sel.Name] = true
					}
				case *ast.AssignStmt:
					if !mentionsPAT {
						return true
					}
					for _, lhs := range n.Lhs {
						if sel, ok := lhs.(*ast.SelectorExpr); ok && slices.Contains(patRowFields, sel.Sel.Name) {
							seen[site+"assign "+sel.Sel.Name] = true
						}
					}
				case *ast.IncDecStmt:
					if sel, ok := n.X.(*ast.SelectorExpr); ok && mentionsPAT && slices.Contains(patRowFields, sel.Sel.Name) {
						seen[site+"assign "+sel.Sel.Name] = true
					}
				case *ast.BasicLit:
					if n.Kind == token.STRING && mentionsPAT {
						if s, err := strconv.Unquote(n.Value); err == nil && slices.Contains(patRowColumns, s) {
							seen[site+"column "+s] = true
						}
					}
				}
				return true
			})
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestPATScopeIsImmutable is the ADR-042 row 042-C5 guard described in the file comment.
//
// dir-listing-ok: globs internal/core/storage (the storage interfaces), not internal/core's sources;
// the core-family walk below uses srcpath.CoreFamilyGoFiles.
func TestPATScopeIsImmutable(t *testing.T) {
	g := guardrules.Rollout(t)
	root := srcpath.RepoRoot()

	// 1. Routes.
	httpDir := filepath.Join(root, "server", "http")
	routes, all, unresolved := scanPATRoutes(g, filepath.Join(httpDir, patFx("router")), patStringConsts(g, httpDir))
	for _, u := range unresolved {
		t.Logf("route prefix not resolvable (walked with a placeholder prefix): %s", u)
	}
	// The guard must see the three token routes, or it proves nothing.
	for _, want := range []patRoute{
		{"GET", "/api/v1/auth/tokens"}, {"POST", "/api/v1/auth/tokens"}, {"DELETE", "/api/v1/auth/tokens/{id}"},
	} {
		if !slices.Contains(routes, want) {
			g.Errorf("the router walk did not find %s (saw %d routes in router.go, %d under auth/tokens): the guard is blind, fix the walk before trusting a green run", want, len(all), len(routes))
		}
	}
	for _, r := range patDisallowedRoutes(routes) {
		g.Errorf("route %s: a personal access token's scope is immutable (ADR-042), the only methods under /auth/tokens are GET, POST and DELETE; to change a restriction the owner revokes the token and mints a new one", r)
	}

	// 2. The storage surface.
	storageFiles, err := filepath.Glob(filepath.Join(root, "internal", "core", "storage", "*.go"))
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	storageFiles = slices.DeleteFunc(storageFiles, func(p string) bool { return strings.HasSuffix(p, "_test.go") })
	bad, seen := scanPATStoreMethods(g, storageFiles)
	if seen == 0 {
		g.Errorf("no PAT method found in internal/core/storage: the interface scan is blind")
	}
	for _, b := range bad {
		g.Errorf("%s: a storage method that is not Create/List/Get/Count/Revoke/BulkRevoke/Touch is a way to rewrite a token row: scope is immutable (ADR-042)", b)
	}

	// 3. Core code.
	files, err := srcpath.CoreFamilyGoFiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range scanPATCoreWrites(g, files, srcpath.CoreFamilyRel) {
		g.Errorf("%s: core code that rewrites a personal access token's scope or restriction: scope is immutable (ADR-042); revoke and re-create instead", s)
	}
}

// Red proof: the same scans over the fixtures. The bad fixture holds an update
// route (PUT, PATCH, Method(PUT), Handle), an Update* storage method, a
// scope assignment and a column write; the good fixture holds only create, list,
// revoke and a field named Scopes on a non-PAT type. Not routed through Rollout,
// so it stays blocking while the real guard is report-only.
func TestPATScopeGuard_RejectsAnUpdatePath(t *testing.T) {
	dir := filepath.Join(srcpath.PkgDir(), "testdata", "patscope")
	ident := func(p string) string { return filepath.Base(p) }

	badRoutes, _, _ := scanPATRoutes(t, filepath.Join(dir, "bad", patFx("router")), patStringConsts(t, filepath.Join(dir, "bad")))
	wantRoutes := []string{
		"ANY /api/v1/auth/tokens/{id}/any",
		"PATCH /api/v1/auth/tokens/{id}",
		"PUT /api/v1/auth/tokens/{id}",
		"PUT /api/v1/auth/tokens/{id}/scope",
	}
	if got := patDisallowedRoutes(badRoutes); !slices.Equal(got, wantRoutes) {
		t.Fatalf("bad router fixture:\n got  %q\n want %q", got, wantRoutes)
	}
	goodRoutes, _, _ := scanPATRoutes(t, filepath.Join(dir, "good", patFx("router")), nil)
	if len(goodRoutes) != 5 || len(patDisallowedRoutes(goodRoutes)) != 0 {
		t.Fatalf("good router fixture: routes %v, disallowed %q", goodRoutes, patDisallowedRoutes(goodRoutes))
	}

	badStore, _ := scanPATStoreMethods(t, []string{filepath.Join(dir, "bad", patFx("iface")), filepath.Join(dir, "bad", patFx("core"))})
	wantStore := []string{patFx("core") + ":store.UpdatePersonalAccessToken", patFx("iface") + ":PATStore.SetPersonalAccessTokenScopes", patFx("iface") + ":PATStore.UpdatePATAllowedCIDRs"}
	if !slices.Equal(badStore, wantStore) {
		t.Fatalf("bad interface fixture:\n got  %q\n want %q", badStore, wantStore)
	}
	if goodStore, n := scanPATStoreMethods(t, []string{filepath.Join(dir, "good", patFx("iface")), filepath.Join(dir, "good", patFx("core"))}); len(goodStore) != 0 || n != 10 {
		t.Fatalf("good interface fixture: bad %q, seen %d (want none, 10)", goodStore, n)
	}

	badCore := scanPATCoreWrites(t, []string{filepath.Join(dir, "bad", patFx("core"))}, ident)
	wantCore := []string{
		patFx("core") + ":KeyorixCore.RescopeColumns|call Updates",
		patFx("core") + ":KeyorixCore.RescopeColumns|column scopes",
		patFx("core") + ":KeyorixCore.WidenOwnPAT|assign ProjectScope",
		patFx("core") + ":KeyorixCore.WidenOwnPAT|call UpdatePersonalAccessToken",
	}
	if !slices.Equal(badCore, wantCore) {
		t.Fatalf("bad core fixture:\n got  %q\n want %q", badCore, wantCore)
	}
	if goodCore := scanPATCoreWrites(t, []string{filepath.Join(dir, "good", patFx("core"))}, ident); len(goodCore) != 0 {
		t.Fatalf("good core fixture reported %q", goodCore)
	}
}
