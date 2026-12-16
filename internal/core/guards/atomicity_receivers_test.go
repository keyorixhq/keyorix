package guards

// atomicity_receivers_test.go — which receivers and which files the atomicity guard
// (atomicity_guard_test.go) walks (#5334).
//
// Before: only methods on *KeyorixCore and *AnomalyDetector, only when the receiver
// variable was named `c`, only in the core family's own directories. A method whose
// receiver is `k *KeyorixCore` (token_expiry_remind.go, permission_baseline.go, ...),
// a new service type that holds a storage.Storage, or code in an internal/core
// subpackage or server/admin was invisible: the guard stayed green on exactly the
// shape it exists to catch.
//
// Now:
//   - the receiver set is DISCOVERED: every struct type of a scanned directory with a
//     field of type storage.Storage / StorageInterface (or a pointer to one) is a receiver, with that field as
//     its storage handle, plus atomicityBaseReceivers (the two the guard always walked,
//     whose handle the discovery cannot see through an interface alias);
//   - the receiver VARIABLE is read from the method (c, k, d, s, ...), not assumed `c`;
//   - the files are the core family plus every non-test file of the internal/core
//     subpackages and of server/admin (atomicitySources);
//   - in those widened roots, a free function that takes a storage.Storage parameter
//     is walked too, through that parameter (atomicityStorageParam).
//
// A hit the pre-widening scan also made (a base receiver named `c`) stays blocking. Every
// other hit is "widened": it is reported through guardrules.Rollout (report-only on pull
// requests, blocking on main and nightly, docs/guard-rollout.d), and the ones that exist
// today are classified in docs/atomicity-exempt.tsv with a reason each.
//
// What this still does not see: a free function with a storage.Storage parameter in
// the core family's own directories (only the widened roots walk them); free functions
// at all in the escape and audit-before-write scans, which walk methods only; a write
// made through a chain of more than atomicityHelperDepth helpers (atomicity_helpers_test.go); a type whose
// storage handle is not a struct field of that type (a handle reached through another
// object); a receiver in a directory outside atomicitySources.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// atomicityBaseReceivers are the receiver types the guard walked before it was
// widened, with the field that holds their storage handle. Both are walked even when
// the field's type is an interface alias discovery does not recognise.
var atomicityBaseReceivers = map[string]string{"KeyorixCore": "storage", "AnomalyDetector": "storage"}

// atomicityBaseIdent is the receiver variable the pre-widening scan assumed.
const atomicityBaseIdent = "c"

// atomicityExtraRoots are repository-relative directories, besides the core family,
// whose non-test files the guard scans; recursive says whether subdirectories count.
var atomicityExtraRoots = []struct {
	dir       string
	recursive bool
}{
	{"internal/core", true},
	{"server/admin", false},
}

// atomicitySources is the core family plus the widened roots, as absolute paths.
func atomicitySources(t testing.TB) []string {
	t.Helper()
	files := coreFamilySources(t)
	seen := map[string]bool{}
	for _, f := range files {
		seen[f] = true
	}
	root := srcpath.RepoRoot()
	skip := map[string]bool{}
	for _, d := range srcpath.CoreTestOnlyDirs {
		skip[filepath.Join(root, filepath.FromSlash(d))] = true
	}
	for _, r := range atomicityExtraRoots {
		base := filepath.Join(root, filepath.FromSlash(r.dir))
		err := filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if p != base && (!r.recursive || d.Name() == "testdata" || skip[p]) {
					return filepath.SkipDir
				}
				return nil
			}
			n := d.Name()
			if !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") || seen[p] {
				return nil
			}
			seen[p] = true
			files = append(files, p)
			return nil
		})
		if err != nil {
			t.Fatalf("atomicity guard: walk %s: %v", r.dir, err)
		}
	}
	slices.Sort(files)
	return files
}

// atomicityStorageFieldType reports whether e names a storage handle type.
func atomicityStorageFieldType(e ast.Expr) bool {
	if star, ok := e.(*ast.StarExpr); ok { // a pointer to the interface is still the handle
		e = star.X
	}
	switch x := e.(type) {
	case *ast.SelectorExpr:
		pkg, ok := x.X.(*ast.Ident)
		return ok && (pkg.Name == "storage" || pkg.Name == "corestorage") && x.Sel.Name == "Storage"
	case *ast.Ident:
		return x.Name == "StorageInterface"
	}
	return false
}

// atomicityReceivers returns, per directory of files, the receiver types (without "*")
// that hold a storage handle, mapped to the name of that field.
func atomicityReceivers(t testing.TB, files []string) map[string]map[string]string {
	t.Helper()
	out := map[string]map[string]string{}
	fset := token.NewFileSet()
	for _, p := range files {
		if strings.Contains(filepath.Base(p), "generated") {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("atomicity guard: cannot parse %s: %v", p, err)
		}
		dir := filepath.Dir(p)
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, s := range gd.Specs {
				ts, ok := s.(*ast.TypeSpec)
				if !ok {
					continue
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok {
					continue
				}
				for _, fl := range st.Fields.List {
					if !atomicityStorageFieldType(fl.Type) {
						continue
					}
					name := "Storage"
					if len(fl.Names) > 0 {
						name = fl.Names[0].Name
					}
					if out[dir] == nil {
						out[dir] = map[string]string{}
					}
					out[dir][ts.Name.Name] = name
					break
				}
			}
		}
	}
	return out
}

// atomicityRecvOf resolves fd's receiver against the receivers of its directory. It
// returns the receiver type as written ("*T" or "T"), the receiver variable, and the
// storage field; ok is false for a function or a method of an unrelated type.
func atomicityRecvOf(fd *ast.FuncDecl, dirRecvs map[string]string) (typ, ident, field string, ok bool) {
	if fd.Recv == nil || len(fd.Recv.List) == 0 || len(fd.Recv.List[0].Names) == 0 {
		return "", "", "", false
	}
	typ = atomicityExprStr(fd.Recv.List[0].Type)
	ident = fd.Recv.List[0].Names[0].Name
	if ident == "_" {
		return "", "", "", false
	}
	name := strings.TrimPrefix(typ, "*")
	if f, found := dirRecvs[name]; found {
		return typ, ident, f, true
	}
	if f, found := atomicityBaseReceivers[name]; found {
		return typ, ident, f, true
	}
	return "", "", "", false
}

// atomicityWidened reports whether a hit on this receiver is outside what the
// pre-widening scan covered (and so is report-only until promoted).
func atomicityWidened(typ, ident string) bool {
	_, base := atomicityBaseReceivers[strings.TrimPrefix(typ, "*")]
	return !base || ident != atomicityBaseIdent
}

// atomicityFnKey is the ledger key of a method: "(*T).M" for the core family, prefixed
// with the directory for the widened roots, whose type names can repeat.
func atomicityFnKey(path, typ, method string) string {
	key := "(" + typ + ")." + method
	if typ == "" {
		key = method // a free function taking a storage.Storage (atomicityStorageParam)
	}
	if atomicityInWidenedRoot(path) {
		return filepath.ToSlash(filepath.Dir(srcpath.CoreFamilyRel(path))) + ":" + key
	}
	return key
}

// atomicityInWidenedRoot reports whether path is a file of a widened root (a core
// subpackage or server/admin), not of the core family's own directories.
func atomicityInWidenedRoot(path string) bool {
	rel := srcpath.CoreFamilyRel(path)
	return strings.HasPrefix(rel, "server/admin/") || strings.HasPrefix(rel, "internal/core/")
}

// atomicityStorageParam returns the name of fd's first storage.Storage parameter, or "".
func atomicityStorageParam(fd *ast.FuncDecl) string {
	if fd.Recv != nil || fd.Type.Params == nil {
		return ""
	}
	for _, field := range fd.Type.Params.List {
		if !atomicityStorageFieldType(field.Type) {
			continue
		}
		for _, n := range field.Names {
			if n.Name != "_" {
				return n.Name
			}
		}
	}
	return ""
}
