package guards

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// atomicity_guard_widened_test.go — TEST-TAILS-DEC-2 item 1 (#5334). The
// blocking guard in atomicity_guard_test.go (scanAtomicityHits) has four blind
// spots, each a way for a two-write function to stay unlisted:
//
//  1. receivers: only `*KeyorixCore` and `*AnomalyDetector` are walked, and the
//     core-to-core call must be spelled `c.<Verb>`; a method on any other type
//     (or a free function) is never looked at;
//  2. helpers: a write is only seen when the verb-named call is in the function
//     itself, so `c.storage.CreateX(...)` plus `c.finishY(ctx)` (finishY writes)
//     counts as ONE write;
//  3. subpackages: only the directories registered in srcpath's core family are
//     scanned, not the other packages under internal/core;
//  4. server/admin, whose offline commands write storage directly
//     (`store.CreateX`), is not scanned at all.
//
// scanAtomicityHitsWide closes 1-3 inside the files it is given and the test
// below feeds it internal/core recursively plus server/admin (4). It keeps the
// old scan's blind spot of no control-flow awareness (two writes on mutually
// exclusive branches count as two) and its verb enumeration
// (atomicityWriteVerbRe, whose derivation is documented there).
//
// HOW "WRITE" IS RECOGNISED, stated because an enumeration is only as complete
// as the idioms it knows: a call whose method name matches atomicityWriteVerbRe
// and whose receiver is (a) a selector ending in .storage/.store/.st, (b) the
// enclosing method's own receiver identifier (any name, any type), or (c) a bare
// identifier c/store/st/storage. A call that is not verb-named counts as one
// write when it resolves, inside the same directory, to a function whose body
// (transitively, to a fixed point) contains a write: `helper(...)` to a free
// function, `<recv>.helper(...)` to a method of the same receiver type. Calls
// through an interface value, a func-typed field or another package are not
// followed (the reported shape of what stays invisible).
//
// The result is REPORT-ONLY (docs/guard-rollout.d row) until the first green
// nightly on main; see docs/guard-rollout-contract.md.

// atomicityWideSideEffectRe names the direct writes that do NOT make a helper a business
// write when followed: audit rows (their ordering has its own AUDIT: namespace and the
// blocking guard's header says an audit-only write is not business state) and
// notifications (best-effort by design). A function that calls such a write DIRECTLY
// still counts it, exactly as the blocking guard does; only the helper hop skips it.
// Without this, every function that calls writeAuditEvent plus one more helper is a hit:
// the first run of this scan reported 286 of them, mostly that shape.
var atomicityWideSideEffectRe = regexp.MustCompile(`Audit|Notification`)

var atomicityWideStorageFields = map[string]bool{"storage": true, "store": true, "st": true}
var atomicityWideStorageIdents = map[string]bool{"c": true, "store": true, "st": true, "storage": true}

// atomicityWideExemptDir holds the classified hits of the widened scan, one or more *.tsv
// fragments, each row `function <TAB> class <TAB> reason`. They are kept apart from
// docs/atomicity-exempt.tsv on purpose: every row of that ledger needs an independent-review
// sidecar (docs/atomicity-exempt.reviewed.d) and is read by statemap and server/faultops,
// which know only the two receivers the old scan walks. A new row is a new fragment file
// (CLAUDE.md, "Shared ledgers"), never an edit of an existing one.
const atomicityWideExemptDir = "../../../docs/atomicity-wide-exempt.d"

// atomicityWideClasses: B, C, D, S are the classes of docs/atomicity-exempt.tsv. U is the
// class of the day-one baseline: a hit that existed when the widened scan was added and
// has NOT been classified yet. It pins the set (a new hit fails, a fixed one makes its row
// stale) without claiming anyone reviewed the function. Class A (a real bug) is fixed,
// never listed.
var atomicityWideClasses = map[string]bool{"B": true, "C": true, "D": true, "S": true, "U": true}

// loadAtomicityWideExempt reads every fragment of dir. A malformed row, an unknown
// class or a key listed twice (in one file or across files) is fatal.
//
// dir-listing-ok: dir is the ledger fragment directory under docs/, not a core source dir.
func loadAtomicityWideExempt(t testing.TB, dir string) map[string]string {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(dir, "*.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	src := map[string]string{}
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("atomicity guard (widened): %v", err)
		}
		for i, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
				continue
			}
			f := strings.Split(line, "\t")
			if len(f) != 3 || f[0] == "" || strings.TrimSpace(f[2]) == "" || !atomicityWideClasses[f[1]] {
				t.Fatalf("atomicity guard (widened): %s:%d: want function<TAB>class(B,C,D,S,U)<TAB>reason, got %q", name, i+1, line)
			}
			if prev, dup := src[f[0]]; dup {
				t.Fatalf("atomicity guard (widened): %s:%d: %q is already listed in %s", name, i+1, f[0], prev)
			}
			src[f[0]] = fmt.Sprintf("%s:%d", filepath.Base(name), i+1)
			out[f[0]] = f[1]
		}
	}
	return out
}

// wideFunc is one function with a body, as the widened scan sees it.
type wideFunc struct {
	key   string // ledger key: "(*T).Fn" or "Fn", prefixed "<dir>:" outside the plain dirs
	local string // "(*T).Fn" or "Fn", the in-directory resolution name
	dir   string
	file  string
	self  string // receiver identifier, "" for a free function
	recv  string // receiver type as "*T"/"T", "" for a free function
	decl  *ast.FuncDecl
}

type wideCall struct {
	name   string
	line   int
	direct bool   // a verb-named write call
	target string // in-directory resolution name when not direct
}

// atomicityExprBase is atomicityExprStr plus generic receivers (T[K]).
func atomicityExprBase(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return "*" + atomicityExprBase(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return atomicityExprBase(t.X)
	case *ast.IndexListExpr:
		return atomicityExprBase(t.X)
	}
	return "?"
}

// wideCalls lists the write-shaped calls of fd outside WithTransaction closures.
func wideCalls(fd *wideFunc, fset *token.FileSet) []wideCall {
	var out []wideCall
	var walk func(n ast.Node, inTx bool)
	walk = func(n ast.Node, inTx bool) {
		ast.Inspect(n, func(m ast.Node) bool {
			call, ok := m.(*ast.CallExpr)
			if !ok {
				return true
			}
			line := fset.Position(call.Pos()).Line
			switch fun := call.Fun.(type) {
			case *ast.Ident:
				if !inTx {
					out = append(out, wideCall{name: fun.Name, line: line, target: fun.Name})
				}
			case *ast.SelectorExpr:
				if fun.Sel.Name == "WithTransaction" {
					walk(fun.X, inTx)
					for _, a := range call.Args {
						walk(a, true)
					}
					return false
				}
				if inTx {
					return true
				}
				verb := atomicityWriteVerbRe.MatchString(fun.Sel.Name)
				switch x := fun.X.(type) {
				case *ast.SelectorExpr:
					if atomicityWideStorageFields[x.Sel.Name] && verb {
						out = append(out, wideCall{name: "storage." + fun.Sel.Name, line: line, direct: true})
					}
				case *ast.Ident:
					self := fd.self != "" && fd.self != "_" && x.Name == fd.self
					switch {
					case verb && (self || atomicityWideStorageIdents[x.Name]):
						out = append(out, wideCall{name: fun.Sel.Name, line: line, direct: true})
					case self && !verb:
						out = append(out, wideCall{name: fun.Sel.Name, line: line, target: "(" + fd.recv + ")." + fun.Sel.Name})
					}
				}
			}
			return true
		})
	}
	walk(fd.decl.Body, false)
	return out
}

// scanAtomicityHitsWide is the widened scan: every non-test, non-generated file in
// files, every function (any receiver or none). plain reports whether a directory's
// functions keep their bare "(*T).Fn" ledger key (the core family does, so the keys
// of the blocking guard stay valid); other directories get "<dir>:" in front.
func scanAtomicityHitsWide(t testing.TB, files []string, plain func(dir string) bool, rel func(path string) string) []atomicityHit {
	t.Helper()
	fset := token.NewFileSet()
	var funcs []*wideFunc
	byLocal := map[string]*wideFunc{}
	for _, p := range files {
		if strings.Contains(filepath.Base(p), "generated") || strings.HasSuffix(p, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("atomicity guard (widened): cannot parse %s: %v", p, err)
		}
		dir := filepath.Dir(p)
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			// init() cannot be called and a package has many of them: no ledger key.
			if !ok || fd.Body == nil || (fd.Recv == nil && fd.Name.Name == "init") {
				continue
			}
			wf := &wideFunc{dir: dir, file: rel(p), decl: fd, local: fd.Name.Name}
			if fd.Recv != nil && len(fd.Recv.List) > 0 {
				wf.recv = atomicityExprBase(fd.Recv.List[0].Type)
				if n := fd.Recv.List[0].Names; len(n) > 0 {
					wf.self = n[0].Name
				}
				wf.local = "(" + wf.recv + ")." + fd.Name.Name
			}
			wf.key = wf.local
			if !plain(dir) {
				wf.key = rel(dir) + ":" + wf.local
			}
			funcs = append(funcs, wf)
			byLocal[dir+"\x00"+wf.local] = wf
		}
	}

	calls := map[*wideFunc][]wideCall{}
	for _, f := range funcs {
		calls[f] = wideCalls(f, fset)
	}
	// writesAny: the function (transitively) performs a write. Fixed point over the
	// in-directory call graph; a cycle simply stops growing.
	writesAny := map[*wideFunc]bool{}
	for changed := true; changed; {
		changed = false
		for _, f := range funcs {
			if writesAny[f] {
				continue
			}
			for _, c := range calls[f] {
				if c.direct && !atomicityWideSideEffectRe.MatchString(c.name) {
					writesAny[f], changed = true, true
					break
				}
				if h := byLocal[f.dir+"\x00"+c.target]; h != nil && h != f && writesAny[h] {
					writesAny[f], changed = true, true
					break
				}
			}
		}
	}

	var hits []atomicityHit
	for _, f := range funcs {
		var writes []string
		for _, c := range calls[f] {
			if c.direct {
				writes = append(writes, fmt.Sprintf("%s@%d", c.name, c.line))
				continue
			}
			if h := byLocal[f.dir+"\x00"+c.target]; h != nil && h != f && writesAny[h] {
				writes = append(writes, fmt.Sprintf("via %s@%d", c.target, c.line))
			}
		}
		if len(writes) >= 2 {
			hits = append(hits, atomicityHit{fn: f.key, file: f.file, writes: writes})
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].fn < hits[j].fn })
	return hits
}

// atomicityWideSources is the scan root of the widened guard: every non-test .go file
// under internal/core (recursively, minus the guard package itself, its test-only
// siblings and testdata) plus the core family (extracted packages elsewhere) and
// server/admin. Returns the absolute files and the directories that keep plain keys.
//
// dir-listing-ok: the core family's own files come from coreFamilySources; the walk adds
// the subpackages of internal/core that the family registry deliberately does not list
// (blind spot 3), and the glob adds server/admin (blind spot 4).
func atomicityWideSources(t testing.TB) (files []string, plainDirs map[string]bool) {
	t.Helper()
	root := srcpath.RepoRoot()
	skip := map[string]bool{"testdata": true, "guards": true, "coretests": true, "storagetest": true}
	seen := map[string]bool{}
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			files = append(files, p)
		}
	}
	for _, p := range coreFamilySources(t) {
		add(p)
	}
	walkRoot := filepath.Join(root, filepath.FromSlash(srcpath.CoreDir))
	err := filepath.WalkDir(walkRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skip[d.Name()] || strings.HasSuffix(d.Name(), ".d") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
			add(p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("atomicity guard (widened): walk %s: %v", walkRoot, err)
	}
	adminDir := filepath.Join(root, "server", "admin")
	ents, err := filepath.Glob(filepath.Join(adminDir, "*.go"))
	if err != nil || len(ents) == 0 {
		t.Fatalf("atomicity guard (widened): no files in %s (err %v): wrong root", adminDir, err)
	}
	for _, p := range ents {
		if !strings.HasSuffix(p, "_test.go") {
			add(p)
		}
	}
	plainDirs = map[string]bool{}
	for _, d := range srcpath.CoreFamilyDirs() {
		plainDirs[d] = true
	}
	sort.Strings(files)
	return files, plainDirs
}

// atomicityWideRel is the repo-relative slash path of p (or p itself outside the repo).
func atomicityWideRel(p string) string {
	root := srcpath.RepoRoot()
	if r, err := filepath.Rel(root, p); err == nil && !strings.HasPrefix(r, "..") {
		return filepath.ToSlash(r)
	}
	return filepath.ToSlash(p)
}

// TestAtomicityGuard_Widened_UnclassifiedMultiWriteFunction reports every function in
// the widened scan root with 2+ writes outside WithTransaction (see the file header)
// that is neither a hit-and-exempt of the blocking guard nor a row of
// docs/atomicity-wide-exempt.d. A row whose function is no longer a hit is reported
// too, so the baseline shrinks as functions are fixed.
func TestAtomicityGuard_Widened_UnclassifiedMultiWriteFunction(t *testing.T) {
	g := guardrules.Rollout(t)
	files, plain := atomicityWideSources(t)
	hits := scanAtomicityHitsWide(t, files, func(d string) bool { return plain[d] }, atomicityWideRel)
	exempt := loadAtomicityExemptions(t, "../../../docs/atomicity-exempt.tsv")
	wide := loadAtomicityWideExempt(t, atomicityWideExemptDir)

	unclassified, stale := atomicityWideVerdict(hits, exempt, wide)
	if len(unclassified) > 0 {
		g.Errorf("atomicity guard (widened): %d function(s) with 2+ writes outside WithTransaction, counting writes "+
			"reached through helpers, any receiver type, internal/core subpackages and server/admin, are neither in "+
			"docs/atomicity-exempt.tsv nor in docs/atomicity-wide-exempt.d. Fix each (class A: wrap the writes in one "+
			"WithTransaction) or classify it (B/C/D/S as in docs/atomicity-exempt.tsv) in a NEW fragment file there. "+
			"Unclassified:\n  %s", len(unclassified), strings.Join(unclassified, "\n  "))
	}
	if len(stale) > 0 {
		g.Errorf("atomicity guard (widened): %d row(s) of docs/atomicity-wide-exempt.d are no longer hits of the widened scan "+
			"(fixed, renamed or deleted): delete them:\n  %s", len(stale), strings.Join(stale, "\n  "))
	}
}

// atomicityWideVerdict is the guard's decision, separated from the tree it reads so the
// planted tests can drive it: hits that neither ledger lists, and rows of the widened
// ledger that are no longer hits.
func atomicityWideVerdict(hits []atomicityHit, exempt map[string]bool, wide map[string]string) (unclassified, stale []string) {
	hit := map[string]bool{}
	for _, h := range hits {
		hit[h.fn] = true
		if exempt[h.fn] || wide[h.fn] != "" {
			continue
		}
		unclassified = append(unclassified, fmt.Sprintf("%s (%s): %s", h.fn, h.file, strings.Join(h.writes, ", ")))
	}
	for fn := range wide {
		if !hit[fn] {
			stale = append(stale, fn)
		}
	}
	sort.Strings(stale)
	return unclassified, stale
}
