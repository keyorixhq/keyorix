package http

// raw_storage_handle_allowlist_guard_test.go — AUTHZ-RAW-STORAGE-AUDIT-1 item 4 (#6184).
//
// (*core.KeyorixCore).Storage() hands out the raw storage handle: every read or
// write through it skips the core's authorization. The audit in
// docs/raw-storage-handle-callsites.md classified each production use (INFRA or
// REQUEST-PATH, with the authorizer and the test that proves the refusal). This
// guard keeps that table true: it fails when a production file not in the
// allowlist uses the method, when an allowlisted file's number of uses changes,
// and when an entry names a file that no longer uses it. A new use is reviewed by
// adding (or editing) its entry, with the reason, and a row in the doc.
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

type rawStorageHandleAllow struct {
	file   string // repo-relative path of the production file
	sites  int    // exact number of uses in the file
	class  string // rawStorageClassInfra or rawStorageClassRequestPath
	reason string
}

// rawStorageHandleAllowlist is filled by the raw_storage_handle_allow_entry_*_test.go
// files. Do not add literals here.
var rawStorageHandleAllowlist = map[string]rawStorageHandleAllow{}

func registerRawStorageHandleAllow(file string, sites int, class, reason string) {
	if _, dup := rawStorageHandleAllowlist[file]; dup {
		panic("raw storage handle allowlist: duplicate entry for " + file)
	}
	rawStorageHandleAllowlist[file] = rawStorageHandleAllow{file: file, sites: sites, class: class, reason: reason}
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

// rawStorageHandleUses returns, per repo-relative production file, the positions
// (file:line) of every use of (*core.KeyorixCore).Storage in the root module.
func rawStorageHandleUses(t *testing.T, root string, patterns ...string) map[string][]string {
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
	uses := map[string][]string{}
	for _, p := range pkgs {
		for _, f := range p.Syntax {
			ast.Inspect(f, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok || !isKeyorixCoreStorage(p.TypesInfo.Uses[sel.Sel]) {
					return true
				}
				pos := p.Fset.Position(sel.Sel.Pos())
				rel, err := filepath.Rel(root, pos.Filename)
				if err != nil {
					rel = pos.Filename
				}
				rel = filepath.ToSlash(rel)
				if strings.HasSuffix(rel, "_test.go") {
					return true
				}
				uses[rel] = append(uses[rel], fmt.Sprintf("%s:%d", rel, pos.Line))
				return true
			})
		}
	}
	return uses
}

// rawStorageHandleViolations compares the uses with the allowlist.
func rawStorageHandleViolations(uses map[string][]string, allow map[string]rawStorageHandleAllow) []string {
	var out []string
	for file, at := range uses {
		e, ok := allow[file]
		switch {
		case !ok:
			out = append(out, fmt.Sprintf("%s: %d use(s) of (*core.KeyorixCore).Storage() in a file not in the allowlist (%s). "+
				"The raw handle skips authorization: call a core method that authorizes instead, or classify the use in "+
				"docs/raw-storage-handle-callsites.md and add server/http/raw_storage_handle_allow_entry_<slug>_test.go with the reason",
				file, len(at), strings.Join(at, ", ")))
		case e.sites != len(at):
			out = append(out, fmt.Sprintf("%s: allowlisted for %d use(s), found %d (%s). Classify the change in "+
				"docs/raw-storage-handle-callsites.md and update the entry's count",
				file, e.sites, len(at), strings.Join(at, ", ")))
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
		if e.sites < 1 || strings.TrimSpace(e.reason) == "" ||
			(e.class != rawStorageClassInfra && e.class != rawStorageClassRequestPath) {
			g.Errorf("allowlist entry %s: want sites >= 1, class %s or %s, and a reason; got %+v",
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
		"fake/a": {file: "fake/a", sites: 2, class: rawStorageClassInfra, reason: "r"},
		"fake/b": {file: "fake/b", sites: 1, class: rawStorageClassRequestPath, reason: "r"},
	}
	cases := []struct {
		name string
		uses map[string][]string
		want []string // substrings, one per expected violation, in sorted order
	}{
		{"exact match", map[string][]string{"fake/a": {"fake/a:1", "fake/a:2"}, "fake/b": {"fake/b:3"}}, nil},
		{"new file", map[string][]string{"fake/a": {"fake/a:1", "fake/a:2"}, "fake/b": {"fake/b:3"}, "fake/c": {"fake/c:9"}}, []string{"fake/c: 1 use(s)"}},
		{"extra use in an allowlisted file", map[string][]string{"fake/a": {"fake/a:1", "fake/a:2", "fake/a:7"}, "fake/b": {"fake/b:3"}}, []string{"fake/a: allowlisted for 2 use(s), found 3"}},
		{"stale entry", map[string][]string{"fake/a": {"fake/a:1", "fake/a:2"}}, []string{"fake/b: allowlisted but no longer uses"}},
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
