// role_create_ceiling_guard_test.go — authzdiff row X-C11 (TEST-GUARDS-AUTHZ-1).
//
// (*KeyorixCore).CreateRoleWithScope has no actor ceiling in core: it bundles
// whatever permission IDs it is given. UpdateRole has one in core. The ceiling
// for a create therefore lives in the transports: each calls Authorize for every
// permission it is about to bundle, before it creates anything (REST
// resolveAndAuthorizePermissions, gRPC resolvePermissionIDs), and
// server/authzdiff/MATRIX.md classifies the row as core refusal "none" with the
// REST and gRPC routes that carry the gate. A third caller that skips the
// ceiling would let an actor mint a role holding permissions it does not hold.
//
// TestRoleCreateCallersSitBehindTheCeiling derives the callers from the code:
// every non-test call of CreateRoleWithScope, and of a five-argument
// CreateRole (the core wrapper's shape; the storage method takes three), in the
// repository's Go files, except the wrapper's own call in
// internal/core/rbac_roles.go. For each caller it requires
//
//  1. a ceiling: an Authorize/AuthorizePrincipal call in the enclosing function,
//     or in a same-package function it calls, positioned before the create call;
//  2. a transport classification: the caller lives under server/http (REST) or
//     server/grpc (gRPC), and MATRIX.md's CreateRoleWithScope row names routes
//     for that transport.
//
// What it does not see: whether the Authorize call checks the permissions that
// are bundled (the authzdiff differential and the #169 tests own that); a
// helper reached through a function value or an interface; functions resolved by
// name only (a same-package function of the same name counts, whatever its
// receiver); Go files under web/, docs/ and testdata/.
//
// It reports through guardrules.Rollout; its report-only rollout row was
// removed after a green nightly (#6355), so it blocks. The
// red proof is TestRoleCreateCeilingGuard_RejectsAThirdCaller over the fixtures
// in testdata/rolecreate (not routed through Rollout).
package guards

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

const (
	roleCreateName      = "CreateRoleWithScope"
	roleCreateWrapper   = "CreateRole"
	roleCreateWrapperAr = 5
	roleCreateDefFile   = "internal/core/rbac_roles.go"
	roleCreateMatrix    = "server/authzdiff/MATRIX.md"
)

// roleCreateFile is a parsed non-test Go file.
type roleCreateFile struct {
	rel  string
	dir  string
	file *ast.File
	fset *token.FileSet
}

// roleCreateLoad parses the non-test Go files under root, skipping the
// directories that hold no production Go code.
func roleCreateLoad(t testing.TB, root string, skipDirs map[string]bool) []roleCreateFile {
	t.Helper()
	var out []roleCreateFile
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && (skipDirs[d.Name()] || strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		f, perr := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if perr != nil {
			t.Fatalf("parse %s: %v", p, perr)
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		out = append(out, roleCreateFile{rel: rel, dir: filepath.Dir(rel), file: f, fset: fset})
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return out
}

// rcFx names a fixture file under testdata/rolecreate (see patFx).
func rcFx(base string) string { return base + ".go" }

func roleCreateIsAuthorize(name string) bool {
	return name == "Authorize" || name == "AuthorizePrincipal"
}

// roleCreateCalleeName returns the called function or method name.
func roleCreateCalleeName(c *ast.CallExpr) string {
	switch f := c.Fun.(type) {
	case *ast.SelectorExpr:
		return f.Sel.Name
	case *ast.Ident:
		return f.Name
	}
	return ""
}

// roleCreateAuthorizers returns, per package directory, the names of the
// functions whose own body calls Authorize/AuthorizePrincipal.
func roleCreateAuthorizers(files []roleCreateFile) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for _, f := range files {
		for _, decl := range f.file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if c, ok := n.(*ast.CallExpr); ok && roleCreateIsAuthorize(roleCreateCalleeName(c)) {
					if out[f.dir] == nil {
						out[f.dir] = map[string]bool{}
					}
					out[f.dir][fd.Name.Name] = true
				}
				return true
			})
		}
	}
	return out
}

// roleCreateIsCreator reports whether c creates a role through core.
func roleCreateIsCreator(c *ast.CallExpr) bool {
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	switch sel.Sel.Name {
	case roleCreateName:
		return true
	case roleCreateWrapper:
		return len(c.Args) == roleCreateWrapperAr && c.Ellipsis == token.NoPos
	}
	return false
}

// scanRoleCreateCallers returns one finding per create call that lacks a
// ceiling or a transport classification, and the number of create calls seen.
// transportOf maps a file's repo-relative path to "REST", "gRPC" or ""; matrix
// is the set of transports the MATRIX.md row names routes for.
func scanRoleCreateCallers(files []roleCreateFile, transportOf func(rel string) string, matrix map[string]bool) (findings []string, callers int) {
	authorizers := roleCreateAuthorizers(files)
	for _, f := range files {
		for _, decl := range f.file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			// Every ceiling position in this function: a direct Authorize call, or a
			// call of a same-package function that authorizes.
			var ceilings []token.Pos
			var creates []*ast.CallExpr
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				name := roleCreateCalleeName(c)
				if roleCreateIsAuthorize(name) || authorizers[f.dir][name] {
					ceilings = append(ceilings, c.Pos())
				}
				if roleCreateIsCreator(c) {
					creates = append(creates, c)
				}
				return true
			})
			for _, c := range creates {
				if f.rel == roleCreateDefFile && fd.Name.Name == roleCreateWrapper {
					continue // the wrapper's own delegation to CreateRoleWithScope
				}
				callers++
				at := f.rel + ":" + patFuncKey(fd) + " (line " + strconv.Itoa(f.fset.Position(c.Pos()).Line) + ")"
				if !slices.ContainsFunc(ceilings, func(p token.Pos) bool { return p < c.Pos() }) {
					findings = append(findings, at+": no actor ceiling (an Authorize call for each bundled permission) before the role is created")
				}
				if tr := transportOf(f.rel); tr == "" {
					findings = append(findings, at+": not under a classified transport (server/http, server/grpc): add the transport and its row to server/authzdiff/MATRIX.md")
				} else if !matrix[tr] {
					findings = append(findings, at+": MATRIX.md's "+roleCreateName+" row names no "+tr+" route")
				}
			}
		}
	}
	sort.Strings(findings)
	return findings, callers
}

// roleCreateMatrixTransports parses MATRIX.md's CreateRoleWithScope row:
// | `name` | exposed | ... | core refusal | gate | REST | gRPC | note |.
func roleCreateMatrixTransports(t testing.TB, matrixPath string) (m map[string]bool, coreRefusal string) {
	t.Helper()
	b, err := os.ReadFile(matrixPath)
	if err != nil {
		t.Fatalf("read %s: %v", matrixPath, err)
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if !strings.HasPrefix(line, "| `"+roleCreateName+"` |") {
			continue
		}
		cols := strings.Split(line, "|")
		if len(cols) < 8 {
			t.Fatalf("%s: row for %s has %d columns, want at least 8: %q", matrixPath, roleCreateName, len(cols), line)
		}
		m = map[string]bool{
			"REST": strings.TrimSpace(cols[6]) != "" && strings.TrimSpace(cols[6]) != "—",
			"gRPC": strings.TrimSpace(cols[7]) != "" && strings.TrimSpace(cols[7]) != "—",
		}
		return m, strings.TrimSpace(cols[4])
	}
	return nil, ""
}

func roleCreateTransportOf(rel string) string {
	switch {
	case strings.HasPrefix(rel, "server/http/"):
		return "REST"
	case strings.HasPrefix(rel, "server/grpc/"):
		return "gRPC"
	}
	return ""
}

func TestRoleCreateCallersSitBehindTheCeiling(t *testing.T) {
	g := guardrules.Rollout(t)
	root := srcpath.RepoRoot()

	matrix, refusal := roleCreateMatrixTransports(g, filepath.Join(root, roleCreateMatrix))
	if matrix == nil {
		g.Errorf("%s has no row for %s: the transport-only classification is gone, restore or regenerate it", roleCreateMatrix, roleCreateName)
		return
	}
	if refusal != "none" {
		// Core gained a ceiling of its own. The transport check below is then
		// redundant, not wrong; say so instead of silently passing.
		t.Logf("%s: %s core refusal is %q (not \"none\"): core enforces a ceiling now, revisit this guard", roleCreateMatrix, roleCreateName, refusal)
	}

	files := roleCreateLoad(g, root, map[string]bool{"node_modules": true, "testdata": true, "web": true, "docs": true, "vendor": true, "tmp": true})
	findings, callers := scanRoleCreateCallers(files, roleCreateTransportOf, matrix)
	// Non-vacuity: today there are two transport callers (REST and gRPC). Fewer
	// means the scan stopped seeing them.
	if callers < 2 {
		g.Errorf("found %d non-test callers of %s, expected at least the REST and gRPC handlers: the scan is blind", callers, roleCreateName)
	}
	for _, f := range findings {
		g.Errorf("%s", f)
	}
}

// Red proof over the fixtures: the bad tree holds a caller with no ceiling, a
// ceiling after the create, a helper that never authorizes, a five-argument
// wrapper call and a third transport; the good tree holds a direct ceiling, a
// helper ceiling, and a storage-shaped CreateRole that is not a creator.
func TestRoleCreateCeilingGuard_RejectsAThirdCaller(t *testing.T) {
	dir := filepath.Join(srcpath.PkgDir(), "testdata", "rolecreate")
	transportOf := func(rel string) string {
		switch {
		case strings.Contains("/"+rel, "/http/"):
			return "REST"
		case strings.Contains("/"+rel, "/grpc/"):
			return "gRPC"
		}
		return ""
	}
	matrix := map[string]bool{"REST": true, "gRPC": true}

	bad, nBad := scanRoleCreateCallers(roleCreateLoad(t, filepath.Join(dir, "bad"), nil), transportOf, matrix)
	if nBad != 5 {
		t.Fatalf("bad fixtures: %d creators, want 5", nBad)
	}
	wantBad := []string{
		rcFx("http/handler") + ":H.CreateCeilingAfter",
		rcFx("http/handler") + ":H.CreateHelperNoAuth",
		rcFx("http/handler") + ":H.CreateNoCeiling",
		rcFx("http/handler") + ":H.CreateViaWrapper",
		rcFx("other/third") + ":T.CreateFromThirdTransport",
	}
	var gotBad []string
	for _, f := range bad {
		gotBad = append(gotBad, f[:strings.Index(f, " (line")])
	}
	gotBad = slices.Compact(gotBad)
	if !slices.Equal(gotBad, wantBad) {
		t.Fatalf("bad fixtures:\n got  %q\n want %q", gotBad, wantBad)
	}
	if n := len(bad); n != 5 {
		t.Fatalf("bad fixtures: %d findings, want 5 (one per bad caller): %q", n, bad)
	}

	good, nGood := scanRoleCreateCallers(roleCreateLoad(t, filepath.Join(dir, "good"), nil), transportOf, matrix)
	if nGood != 3 || len(good) != 0 {
		t.Fatalf("good fixtures: %d creators, findings %q (want 3 creators, none)", nGood, good)
	}

	// A matrix row that names no gRPC route fails the gRPC caller.
	noGRPC, _ := scanRoleCreateCallers(roleCreateLoad(t, filepath.Join(dir, "good"), nil), transportOf, map[string]bool{"REST": true})
	if len(noGRPC) != 1 || !strings.Contains(noGRPC[0], "names no gRPC route") {
		t.Fatalf("matrix without a gRPC route: %q", noGRPC)
	}
}
