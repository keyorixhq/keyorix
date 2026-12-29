package http

// raw_storage_handle_allowlist_guard_test.go — AUTHZ-RAW-STORAGE-AUDIT-1 item 4 (#6184).
//
// (*core.KeyorixCore).Storage() hands out the raw storage handle: every read or
// write through it skips the core's authorization. The audit in
// docs/raw-storage-handle-callsites.md classified each production use (INFRA or
// REQUEST-PATH, with the authorizer and the test that proves the refusal). This
// guard keeps that table true: it fails when a production file not in the
// allowlist uses the method, when an allowlisted file's uses change, and when an
// entry names a file that no longer uses it. An allowlisted use is recorded as
// file + use + count, where the use is what the handle is used for (see
// rawStorageUseKey): the storage method called on it, a type assertion on it, or
// the function it is passed to. Swapping one read for another in an allowed file
// therefore changes the recorded uses and fails the guard, at the same count. A
// new use is reviewed by adding (or editing) its entry, with the reason, and a
// row in the doc.
//
// The allowlist is a one-file-per-entry registry (pattern:
// server/faultops/REGISTRY-ENTRIES.md): raw_storage_handle_allow_entry_<slug>_test.go
// calls registerRawStorageHandleAllow from init(), reason comment above it.
//
// Identification is by go/types, not by text: a use is any selector whose object
// is the method Storage of the named type internal/core.KeyorixCore, so calls,
// method values (f := c.Storage) and calls through a renamed import or a local
// variable of the type are all counted, and Storage methods of other types and
// comments are not. What it does NOT see: _test.go files (out of scope by
// design), packages outside the root module (operator/ is its own module and
// cannot import internal/core), and reflection (reflect.Value.MethodByName),
// which nothing in the repo uses on KeyorixCore. Build-tagged files are loaded
// with the default tags only.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

const (
	rawStorageClassInfra       = "INFRA"
	rawStorageClassRequestPath = "REQUEST-PATH"
)

// rawStorageCalls maps a use key (rawStorageUseKey) to its exact number of uses in
// one file.
type rawStorageCalls map[string]int

type rawStorageHandleAllow struct {
	file   string          // repo-relative path of the production file
	calls  rawStorageCalls // exact uses in the file, per use key
	class  string          // rawStorageClassInfra or rawStorageClassRequestPath
	reason string
}

func (e rawStorageHandleAllow) total() int {
	n := 0
	for _, c := range e.calls {
		n += c
	}
	return n
}

// rawStorageUse is one use of the handle: where it is and what it is used for.
type rawStorageUse struct {
	pos string // file:line
	key string // rawStorageUseKey
}

// rawStorageHandleAllowlist is filled by the raw_storage_handle_allow_entry_*_test.go
// files. Do not add literals here.
var rawStorageHandleAllowlist = map[string]rawStorageHandleAllow{}

func registerRawStorageHandleAllow(file string, calls rawStorageCalls, class, reason string) {
	if _, dup := rawStorageHandleAllowlist[file]; dup {
		panic("raw storage handle allowlist: duplicate entry for " + file)
	}
	rawStorageHandleAllowlist[file] = rawStorageHandleAllow{file: file, calls: calls, class: class, reason: reason}
}

const keyorixCorePkg = "github.com/keyorixhq/keyorix/internal/core"

// isKeyorixCoreStorage reports whether obj is the method (*core.KeyorixCore).Storage.
func isKeyorixCoreStorage(obj types.Object) bool {
	fn, ok := obj.(*types.Func)
	if !ok || fn.Name() != "Storage" || fn.Pkg() == nil || fn.Pkg().Path() != keyorixCorePkg {
		return false
	}
	recv := fn.Type().(*types.Signature).Recv()
	if recv == nil {
		return false
	}
	rt := recv.Type()
	if p, ok := rt.(*types.Pointer); ok {
		rt = p.Elem()
	}
	named, ok := rt.(*types.Named)
	return ok && named.Obj().Name() == "KeyorixCore"
}

// rawStorageUseKey says what the handle is used for at the selector that ends
// stack (stack is the path from the file down to the selector expression
// X.Storage):
//
//   - X.Storage().Method(...)            -> "Method"
//   - X.Storage().(T)                    -> "type-assert T"
//   - f(..., X.Storage(), ...)           -> "passed to f"
//   - X.Storage as a value, not called   -> "method value"
//   - any other shape (assigned, returned, parenthesized, ...) -> "other <node type>"
//
// An "other" key is never pre-allowed by an entry that predates it, so a new
// shape is reviewed rather than counted as one of the known ones.
func rawStorageUseKey(stack []ast.Node) string {
	at := func(back int) ast.Node {
		if i := len(stack) - 1 - back; i >= 0 {
			return stack[i]
		}
		return nil
	}
	sel := at(0)
	call, ok := at(1).(*ast.CallExpr)
	if !ok || call.Fun != sel {
		return "method value"
	}
	switch p := at(2).(type) {
	case *ast.SelectorExpr:
		if p.X == ast.Expr(call) {
			return p.Sel.Name
		}
	case *ast.TypeAssertExpr:
		if p.X == ast.Expr(call) {
			if p.Type == nil {
				return "type-switch"
			}
			return "type-assert " + types.ExprString(p.Type)
		}
	case *ast.CallExpr:
		for _, a := range p.Args {
			if a == ast.Expr(call) {
				return "passed to " + types.ExprString(p.Fun)
			}
		}
	}
	return fmt.Sprintf("other %T", at(2))
}

// collectRawStorageUses returns, per repo-relative production file, every use of
// (*core.KeyorixCore).Storage in files, with its use key.
func collectRawStorageUses(fset *token.FileSet, files []*ast.File, info *types.Info, root string) map[string][]rawStorageUse {
	uses := map[string][]rawStorageUse{}
	for _, f := range files {
		var stack []ast.Node
		ast.Inspect(f, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, n)
			sel, ok := n.(*ast.SelectorExpr)
			if !ok || !isKeyorixCoreStorage(info.Uses[sel.Sel]) {
				return true
			}
			pos := fset.Position(sel.Sel.Pos())
			rel, err := filepath.Rel(root, pos.Filename)
			if err != nil {
				rel = pos.Filename
			}
			rel = filepath.ToSlash(rel)
			if strings.HasSuffix(rel, "_test.go") {
				return true
			}
			uses[rel] = append(uses[rel], rawStorageUse{pos: fmt.Sprintf("%s:%d", rel, pos.Line), key: rawStorageUseKey(stack)})
			return true
		})
	}
	return uses
}

// rawStorageHandleUses returns, per repo-relative production file, every use of
// (*core.KeyorixCore).Storage in the root module.
func rawStorageHandleUses(t *testing.T, root string, patterns ...string) map[string][]rawStorageUse {
	t.Helper()
	cfg := &packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedTypes | packages.NeedTypesInfo | packages.NeedSyntax,
		Dir:  root,
	}
	pkgs, err := packages.Load(cfg, patterns...)
	if err != nil {
		t.Fatalf("load packages: %v", err)
	}
	var loadErrs []string
	packages.Visit(pkgs, nil, func(p *packages.Package) {
		for _, e := range p.Errors {
			loadErrs = append(loadErrs, e.Error())
		}
	})
	// A package that does not type-check has no TypesInfo for its uses: a call in
	// it would be invisible, so a load error fails the guard instead of passing it.
	if len(loadErrs) > 0 {
		t.Fatalf("type-checking failed, uses would be missed:\n%s", strings.Join(loadErrs, "\n"))
	}
	uses := map[string][]rawStorageUse{}
	for _, p := range pkgs {
		for file, at := range collectRawStorageUses(p.Fset, p.Syntax, p.TypesInfo, root) {
			uses[file] = append(uses[file], at...)
		}
	}
	return uses
}

func rawStoragePositions(at []rawStorageUse) string {
	out := make([]string, len(at))
	for i, u := range at {
		out[i] = u.key + " at " + u.pos
	}
	return strings.Join(out, ", ")
}

// rawStorageHandleViolations compares the uses with the allowlist.
func rawStorageHandleViolations(uses map[string][]rawStorageUse, allow map[string]rawStorageHandleAllow) []string {
	var out []string
	for file, at := range uses {
		e, ok := allow[file]
		if !ok {
			out = append(out, fmt.Sprintf("%s: %d use(s) of (*core.KeyorixCore).Storage() in a file not in the allowlist (%s). "+
				"The raw handle skips authorization: call a core method that authorizes instead, or classify the use in "+
				"docs/raw-storage-handle-callsites.md and add server/http/raw_storage_handle_allow_entry_<slug>_test.go with the reason",
				file, len(at), rawStoragePositions(at)))
			continue
		}
		found := rawStorageCalls{}
		for _, u := range at {
			found[u.key]++
		}
		var diffs []string
		for key, n := range found {
			if e.calls[key] != n {
				diffs = append(diffs, fmt.Sprintf("%q allowlisted %d, found %d", key, e.calls[key], n))
			}
		}
		for key, n := range e.calls {
			if _, seen := found[key]; !seen {
				diffs = append(diffs, fmt.Sprintf("%q allowlisted %d, found 0", key, n))
			}
		}
		if len(diffs) > 0 {
			sort.Strings(diffs)
			out = append(out, fmt.Sprintf("%s: the uses differ from the allowlist: %s (found: %s). Classify the change in "+
				"docs/raw-storage-handle-callsites.md and update the entry's calls",
				file, strings.Join(diffs, "; "), rawStoragePositions(at)))
		}
	}
	for file := range allow {
		if _, ok := uses[file]; !ok {
			out = append(out, fmt.Sprintf("%s: allowlisted but no longer uses (*core.KeyorixCore).Storage(): delete its entry and its doc rows", file))
		}
	}
	sort.Strings(out)
	return out
}

func TestRawStorageHandleUsesAreAllowlisted(t *testing.T) {
	t.Parallel()
	g := guardrules.Rollout(t)

	for file, e := range rawStorageHandleAllowlist {
		bad := e.total() < 1
		for _, n := range e.calls {
			bad = bad || n < 1
		}
		if bad || strings.TrimSpace(e.reason) == "" ||
			(e.class != rawStorageClassInfra && e.class != rawStorageClassRequestPath) {
			g.Errorf("allowlist entry %s: want at least one use, every count >= 1, class %s or %s, and a reason; got %+v",
				file, rawStorageClassInfra, rawStorageClassRequestPath, e)
		}
	}

	root := srcpath.RepoRoot()
	uses := rawStorageHandleUses(t, root, "./...")

	// Vacuity: the method must still exist under that name, and the scan must see
	// the uses the allowlist names. Zero uses means the identification broke (a
	// rename, a moved package, a lost Mode bit), not that the code is clean.
	total := 0
	for _, at := range uses {
		total += len(at)
	}
	if total == 0 {
		t.Fatalf("found no use of %s.(*KeyorixCore).Storage in %s: the method was renamed or the scan is blind; "+
			"update the guard rather than letting it pass vacuously", keyorixCorePkg, root)
	}
	t.Logf("%d use(s) of (*core.KeyorixCore).Storage() in %d production file(s); %d allowlist entries",
		total, len(uses), len(rawStorageHandleAllowlist))

	for _, v := range rawStorageHandleViolations(uses, rawStorageHandleAllowlist) {
		g.Error(v)
	}
}

// TestRawStorageHandleViolations_Cases pins the comparison on known inputs, so a
// green guard means "matches the allowlist", not "compares nothing".
func TestRawStorageHandleViolations_Cases(t *testing.T) {
	t.Parallel()
	allow := map[string]rawStorageHandleAllow{
		"fake/a": {file: "fake/a", calls: rawStorageCalls{"GetSecret": 1, "GetUser": 1}, class: rawStorageClassInfra, reason: "r"},
		"fake/b": {file: "fake/b", calls: rawStorageCalls{"passed to lockedRun": 1}, class: rawStorageClassRequestPath, reason: "r"},
	}
	use := func(file string, keys ...string) []rawStorageUse {
		var out []rawStorageUse
		for i, k := range keys {
			out = append(out, rawStorageUse{pos: fmt.Sprintf("%s:%d", file, i+1), key: k})
		}
		return out
	}
	base := func() map[string][]rawStorageUse {
		return map[string][]rawStorageUse{
			"fake/a": use("fake/a", "GetSecret", "GetUser"),
			"fake/b": use("fake/b", "passed to lockedRun"),
		}
	}
	with := func(f func(m map[string][]rawStorageUse)) map[string][]rawStorageUse {
		m := base()
		f(m)
		return m
	}
	cases := []struct {
		name string
		uses map[string][]rawStorageUse
		want []string // substrings, one per expected violation, in sorted order
	}{
		{"exact match", base(), nil},
		{"new file", with(func(m map[string][]rawStorageUse) { m["fake/c"] = use("fake/c", "GetSecret") }),
			[]string{"fake/c: 1 use(s)"}},
		{"extra use of an allowed method", with(func(m map[string][]rawStorageUse) { m["fake/a"] = use("fake/a", "GetSecret", "GetUser", "GetUser") }),
			[]string{`fake/a: the uses differ from the allowlist: "GetUser" allowlisted 1, found 2`}},
		// The case the per-file count missed: one raw read swapped for another, same
		// file, same count.
		{"one read swapped for another, same count", with(func(m map[string][]rawStorageUse) { m["fake/a"] = use("fake/a", "GetSecret", "ListSecrets") }),
			[]string{`"GetUser" allowlisted 1, found 0; "ListSecrets" allowlisted 0, found 1`}},
		{"same method twice instead of two methods", with(func(m map[string][]rawStorageUse) { m["fake/a"] = use("fake/a", "GetSecret", "GetSecret") }),
			[]string{`"GetSecret" allowlisted 1, found 2`}},
		{"handle now passed on instead of read", with(func(m map[string][]rawStorageUse) { m["fake/b"] = use("fake/b", "passed to otherRun") }),
			[]string{`"passed to lockedRun" allowlisted 1, found 0; "passed to otherRun" allowlisted 0, found 1`}},
		{"stale entry", with(func(m map[string][]rawStorageUse) { delete(m, "fake/b") }),
			[]string{"fake/b: allowlisted but no longer uses"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := rawStorageHandleViolations(tc.uses, allow)
			if len(got) != len(tc.want) {
				t.Fatalf("got %d violation(s) %q, want %d", len(got), got, len(tc.want))
			}
			for i, w := range tc.want {
				if !strings.Contains(got[i], w) {
					t.Errorf("violation %d = %q, want it to contain %q", i, got[i], w)
				}
			}
		})
	}
}

// TestRawStorageUseKey_Shapes pins the key for each syntactic shape a use can
// take, on parsed source (the key reads only the syntax around the selector).
func TestRawStorageUseKey_Shapes(t *testing.T) {
	t.Parallel()
	cases := []struct{ name, expr, want string }{
		{"direct call", `x.Storage().GetSecret(ctx, 1)`, "GetSecret"},
		{"passed as argument", `lockedRun(ctx, x.Storage(), 1)`, "passed to lockedRun"},
		{"passed to a qualified function", `core.NewAnomalyDetector(x.Storage())`, "passed to core.NewAnomalyDetector"},
		{"type assertion", `x.Storage().(io.Closer)`, "type-assert io.Closer"},
		{"type switch", `x.Storage().(type)`, "type-switch"},
		{"method value", `x.Storage`, "method value"},
		{"assigned to a variable", `st := x.Storage()`, "other *ast.AssignStmt"},
		{"returned", `func() any { return x.Storage() }`, "other *ast.ReturnStmt"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := "package p\nfunc f() {\n"
			switch {
			case strings.HasPrefix(tc.expr, "st :="), strings.HasPrefix(tc.expr, "func()"):
				src += tc.expr + "\n"
			case strings.HasSuffix(tc.expr, ".(type)"):
				src += "switch " + tc.expr + " {}\n"
			default:
				src += "_ = " + tc.expr + "\n"
			}
			src += "}\n"
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "p.go", src, 0)
			if err != nil {
				t.Fatalf("parse %q: %v", src, err)
			}
			var got []string
			var stack []ast.Node
			ast.Inspect(f, func(n ast.Node) bool {
				if n == nil {
					stack = stack[:len(stack)-1]
					return true
				}
				stack = append(stack, n)
				if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Storage" {
					got = append(got, rawStorageUseKey(stack))
				}
				return true
			})
			if len(got) != 1 || got[0] != tc.want {
				t.Fatalf("keys for %q = %q, want [%q]", tc.expr, got, tc.want)
			}
		})
	}
}
