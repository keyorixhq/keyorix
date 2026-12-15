package healthscan

// walk_guard_test.go: INV-HEALTHSCAN-walk-bounded guards.
//
//   - TestWalkBoundsMirrorVaultsource: the three bound constants equal vaultsource's.
//   - TestVaultListingLoopsGoThroughSharedBound: a function in this package that recurses over a
//     Vault listing, or reads/lists once per name inside a loop, must count its requests on a
//     walkBound (wb.request() / wb.list()).
//
// What the call-site guard does NOT see: mutual recursion (f -> g -> f), a loop that reaches the
// network only through a helper it calls (countTopLevelSecrets is such a helper, and its caller
// is covered by TestEveryServerDrivenLoopStopsAtRequestBound instead), and listings made through
// a method other than the names in listingCalls. Add a name to listingCalls when a new listing
// helper appears.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// listingCalls are the functions and methods that put one request on the wire against a Vault
// listing or read endpoint. Derived from client.go / checkutil.go / access_read.go, which are
// the only places a request is built or wrapped.
var listingCalls = map[string]bool{"listJSON": true, "getJSON": true, "ListKVKeys": true, "List": true, "Get": true}

// boundCalls are the walkBound methods that count a request.
var boundCalls = map[string]bool{"request": true, "list": true}

func callName(call *ast.CallExpr) string {
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

// unboundedListingFuncs returns "file:func: reason" for every function in src that violates the
// rule: (1) it calls itself and calls a listing function, or (2) it calls a listing function
// inside a for/range body; and in both cases never calls wb.request()/wb.list().
func unboundedListingFuncs(t *testing.T, filename string, src any) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", filename, err)
	}
	var bad []string
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		var lists, recursive, bounded, listsInLoop bool
		inLoop := func(n ast.Node) {
			ast.Inspect(n, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok && listingCalls[callName(call)] {
					listsInLoop = true
				}
				return true
			})
		}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				name := callName(n)
				if listingCalls[name] {
					lists = true
				}
				if name == fd.Name.Name {
					recursive = true
				}
				if sel, ok := n.Fun.(*ast.SelectorExpr); ok && boundCalls[sel.Sel.Name] {
					bounded = true
				}
			case *ast.RangeStmt:
				inLoop(n.Body)
			case *ast.ForStmt:
				inLoop(n.Body)
			}
			return true
		})
		pos := filepath.Base(filename) + ":" + fd.Name.Name
		switch {
		case recursive && lists && !bounded:
			bad = append(bad, pos+": recurses over a Vault listing without counting on a walkBound")
		case listsInLoop && !bounded:
			bad = append(bad, pos+": reads or lists once per name in a loop without counting on a walkBound")
		}
	}
	return bad
}

func TestVaultListingLoopsGoThroughSharedBound(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no package files: %v", err)
	}
	scanned := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		scanned++
		for _, v := range unboundedListingFuncs(t, name, nil) {
			t.Errorf("%s (INV-HEALTHSCAN-walk-bounded: create a walkBound with newWalkBound(c) and call wb.request() before each request)", v)
		}
	}
	if scanned < 10 {
		t.Fatalf("scanned only %d source files; the glob is wrong", scanned)
	}
}

// TestVaultListingGuard_RedOnKnownBadGreenOnKnownGood: a guard nobody has watched fail is not a
// guard. The known-bad sources are the shapes this PR fixed.
func TestVaultListingGuard_RedOnKnownBadGreenOnKnownGood(t *testing.T) {
	const badRecursive = `package healthscan
func walkAgain(ctx context.Context, c *Client, prefix string) error {
	_, err := listJSON(ctx, c, "x/metadata/"+prefix, nil)
	if err != nil { return err }
	return walkAgain(ctx, c, prefix+"s/")
}`
	const badLoop = `package healthscan
func readAll(ctx context.Context, c *Client, names []string) error {
	for _, n := range names {
		if _, err := getJSON(ctx, c, "roles/"+n, nil); err != nil { return err }
	}
	return nil
}`
	const good = `package healthscan
func walkBounded(ctx context.Context, c *Client, wb *walkBound, prefix string) error {
	if err := wb.list(0); err != nil { return err }
	_, err := listJSON(ctx, c, "x/metadata/"+prefix, nil)
	if err != nil { return err }
	return walkBounded(ctx, c, wb, prefix+"s/")
}
func readBounded(ctx context.Context, c *Client, wb *walkBound, names []string) error {
	for _, n := range names {
		if err := wb.request(); err != nil { return err }
		if _, err := getJSON(ctx, c, "roles/"+n, nil); err != nil { return err }
	}
	return nil
}
func single(ctx context.Context, c *Client) error { _, err := getJSON(ctx, c, "sys/health", nil); return err }`
	for name, src := range map[string]string{"badRecursive": badRecursive, "badLoop": badLoop} {
		if got := unboundedListingFuncs(t, name+".go", src); len(got) != 1 {
			t.Errorf("%s: guard reported %v, want exactly one violation", name, got)
		}
	}
	if got := unboundedListingFuncs(t, "good.go", good); len(got) != 0 {
		t.Errorf("guard flagged known-good code: %v", got)
	}
}

// vaultsourceBound evaluates one integer constant in vaultsource/vault.go: a literal (with
// underscores) or "<int> * <const>". Parsed, not imported, because vaultsource keeps them
// unexported and this package must not change it.
func vaultsourceBound(t *testing.T, name string) int {
	t.Helper()
	path := filepath.Join("..", "vaultsource", "vault.go")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	exprs := map[string]ast.Expr{}
	for _, d := range f.Decls {
		if gd, ok := d.(*ast.GenDecl); ok && gd.Tok == token.CONST {
			for _, sp := range gd.Specs {
				vs := sp.(*ast.ValueSpec)
				for i, id := range vs.Names {
					if i < len(vs.Values) {
						exprs[id.Name] = vs.Values[i]
					}
				}
			}
		}
	}
	var eval func(e ast.Expr) int
	eval = func(e ast.Expr) int {
		switch e := e.(type) {
		case *ast.BasicLit:
			n, err := strconv.Atoi(strings.ReplaceAll(e.Value, "_", ""))
			if err != nil {
				t.Fatalf("vaultsource constant literal %q: %v", e.Value, err)
			}
			return n
		case *ast.Ident:
			x, ok := exprs[e.Name]
			if !ok {
				t.Fatalf("vaultsource/vault.go has no constant %s", e.Name)
			}
			return eval(x)
		case *ast.BinaryExpr:
			if e.Op != token.MUL {
				t.Fatalf("unsupported operator %s in vaultsource bound", e.Op)
			}
			return eval(e.X) * eval(e.Y)
		}
		t.Fatalf("unsupported expression %T in vaultsource bound", e)
		return 0
	}
	x, ok := exprs[name]
	if !ok {
		t.Fatalf("vaultsource/vault.go has no constant %s", name)
	}
	return eval(x)
}

func TestWalkBoundsMirrorVaultsource(t *testing.T) {
	for name, mine := range map[string]int{
		"maxWalkDepth":    maxWalkDepth,
		"maxWalkLists":    maxWalkLists,
		"maxWalkRequests": maxWalkRequests,
	} {
		if theirs := vaultsourceBound(t, name); theirs != mine {
			t.Errorf("%s = %d here but %d in vaultsource: healthscan and vaultsource must give up on the same tree (INV-HEALTHSCAN-walk-bounded)", name, mine, theirs)
		}
	}
}
