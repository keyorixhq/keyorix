package guards

// audit_restart_unfinished_guard_test.go — RESTART-UNFINISHED-GUARD-1, the
// default-ci guard of INV-CORE-audit-restart-unfinished-refusals (ADR-134
// §10.1 rule 6, §10.2 rows 19-20).
//
// The defect class: an operation that removes audit rows or changes the
// checkpoint key runs while a segment restart is unfinished. A purge removes
// rows the restart's plan certified; a key change leaves the record signed
// under a key restart-chain --resume-seal can no longer derive. Until
// RESTART-UNFINISHED-GUARD-1 the purge, rotate-kek and migrate-provider all
// ran. The behavioural proofs are internal/core
// (audit_restart_unfinished_*_test.go) and server/admin
// (restart_unfinished_*_test.go, SQLite and PostgreSQL); this guard keeps a
// new path from skipping the check.
//
// What it asserts:
//
//	(a) in package core (and its family, srcpath.CoreFamilyGoFiles), every
//	    function that calls an audit-row removal on a storage handle (a method
//	    of the core storage interface named Delete*Audit*, Purge*Audit*,
//	    Drop*Audit*, Truncate*Audit* or MigrateAudit*) or builds a key
//	    transition record (buildAuditKeyTransition) calls
//	    refuseWhileAuditRestartUnfinished before it, unless it is in
//	    restartUnfinishedExempt with a reason; and the helper really consults
//	    the unfinished-restart verdict (auditRestartUnfinishedProblem);
//	(b) outside package core and the storage implementations (server/, cli/,
//	    cmd/, the rest of internal/), no file calls such a storage method or
//	    deletes from audit_events itself: a new admin purge command goes
//	    through a guarded core function;
//	(c) outside internal/encryption, every KEK change (a call named
//	    RotateKEKPassphrase* or RewrapDEK*) is a *Prepare variant whose prepare
//	    argument is an encryptionops prepareWith(...) call, and in
//	    internal/encryptionops prepareWith calls the audit prepare, which calls
//	    core's PrepareAuditKeyTransition (guarded by (a)): a new key command
//	    cannot write key files without the core refusing first.
//
// What it does NOT see: an outside-core storage call whose method name is
// also a *KeyorixCore method (today MigrateAuditChainEncoding; logged), an
// audit row removal through a storage method whose
// name has none of the shapes in (a) (a new shape is added to
// restartUnfinishedSinkName), raw SQL built without the literal
// "audit_events", a key file written without the encryption package's
// rotation methods, and whether the check runs on every branch before the
// sink (it checks source order, as the legal-hold guard does).

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// restartUnfinishedSinkName matches the storage methods that remove or rewrite
// audit rows.
var restartUnfinishedSinkName = regexp.MustCompile(`^((Delete|Purge|Drop|Truncate)\w*Audit\w*|MigrateAudit\w*)$`)

const (
	restartUnfinishedHelper   = "refuseWhileAuditRestartUnfinished"
	restartUnfinishedVerdict  = "auditRestartUnfinishedProblem"
	restartUnfinishedKeyBuild = "buildAuditKeyTransition"
)

// restartUnfinishedExemptEntry is a function that reaches a sink without the
// check. reason cites the code or test that keeps it from acting while a
// restart is unfinished. Keys: "internal/core.<Func>" for (a),
// "outside:<dir>.<Func>" for (b), "kek:<dir>.<Func>" for (c).
type restartUnfinishedExemptEntry struct{ reason string }

var restartUnfinishedExempt = map[string]restartUnfinishedExemptEntry{}

var restartUnfinishedExemptReg = mapRegistry[restartUnfinishedExemptEntry]{table: restartUnfinishedExempt, label: "restartUnfinishedExempt"}

func registerRestartUnfinishedExempt(key string, e restartUnfinishedExemptEntry) {
	restartUnfinishedExemptReg.add(key, e)
}

// ruStorageSinks is the set of core storage interface methods the sink shape
// matches, derived from internal/core/storage so (b) follows the interface.
// dir-listing-ok: reads the storage interface package, not core's sources.
func ruStorageSinks(t *testing.T) map[string]bool {
	t.Helper()
	dir := filepath.Join(srcpath.RepoRoot(), "internal", "core", "storage")
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	sinks := map[string]bool{}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, 0)
		require.NoError(t, err)
		ast.Inspect(f, func(n ast.Node) bool {
			it, ok := n.(*ast.InterfaceType)
			if !ok {
				return true
			}
			for _, m := range it.Methods.List {
				for _, name := range m.Names {
					if restartUnfinishedSinkName.MatchString(name.Name) {
						sinks[name.Name] = true
					}
				}
			}
			return true
		})
	}
	require.True(t, sinks["DeleteAuditLogsBefore"], "the storage interface no longer has DeleteAuditLogsBefore: the sink derivation broke")
	return sinks
}

func TestAuditRestartUnfinished_CoreSinksRefuseFirst(t *testing.T) {
	g := guardrules.Rollout(t)
	fset, files := lhParseCore(t)

	h := lhFindFunc(t, files, restartUnfinishedHelper)
	require.True(g, lhFirstPos(h.Body, func(ce *ast.CallExpr) bool { return lhCalleeName(ce) == restartUnfinishedVerdict }).IsValid(),
		"%s must consult %s: a check that does not read the verdict refuses nothing", restartUnfinishedHelper, restartUnfinishedVerdict)

	var bad []string
	checked, guarded, usedExempt := 0, map[string]bool{}, map[string]bool{}
	for _, f := range files {
		for _, d := range f.file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Name.Name == restartUnfinishedHelper {
				continue
			}
			refuse := lhFirstPos(fd.Body, func(ce *ast.CallExpr) bool { return lhCalleeName(ce) == restartUnfinishedHelper })
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				ce, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				name := lhCalleeName(ce)
				if name != restartUnfinishedKeyBuild {
					if !restartUnfinishedSinkName.MatchString(name) {
						return true
					}
					if _, onCore := lhReceiver(ce); onCore {
						return true // a core method (checked where it is declared), not a storage call
					}
				}
				checked++
				if refuse.IsValid() && refuse < ruRunsAt(fd.Body, ce) {
					guarded[fd.Name.Name] = true
					return true
				}
				if _, ok := restartUnfinishedExempt["internal/core."+fd.Name.Name]; ok {
					usedExempt["internal/core."+fd.Name.Name] = true
					return true
				}
				bad = append(bad, fset.Position(ce.Pos()).String()+" "+fd.Name.Name+" -> "+name)
				return true
			})
		}
	}
	sort.Strings(bad)
	require.Empty(g, bad, "a function that removes or rewrites audit rows, or builds a checkpoint key transition, must call %s "+
		"before it (ADR-134 §10.1 rule 6, §10.2 rows 19-20: refused while a segment restart is unfinished), or be registered "+
		"with registerRestartUnfinishedExempt in its own restart_unfinished_exempt_entry_<slug>_test.go file, citing why",
		restartUnfinishedHelper)

	// Scanner sanity: the two guarded entries are seen as guarded, so a green
	// result is not a scanner that matched nothing.
	for _, want := range []string{"PurgeAuditLogs", "PrepareAuditKeyTransition"} {
		require.True(g, guarded[want], "%s is no longer seen as refusing first: it lost its %s call, or the scanner broke", want, restartUnfinishedHelper)
	}
	require.GreaterOrEqual(g, checked, 4, "fewer sink calls than at writing (4): the scanner broke")
	ruRequireNoStaleExempt(g, "internal/core.", usedExempt)
}

// ruRunsAt is the source position at which the sink call ce runs, for the
// source-order check. A call inside a func literal bound to a local name
// (purge := func(tx storage.Storage) error {...}, run later through
// WithTransaction) runs where that name is first called, not where the literal
// is written: PurgeAuditLogs declares its transaction body above the retry loop
// that refuses before each attempt (#6263). The literal is followed only when a
// direct call of its name is the only way it can run: the name is bound once in
// the function and every other use of it is the callee of a direct call. A
// literal that is never called by name, passed or copied as a value
// (WithTransaction(ctx, purge), run := purge), rebound, or whose name is also
// used by a shadowing binding keeps its own position, so it is checked as
// written (#6355 review). The match is by name, not by object: it is stricter
// than scope resolution and fails closed.
func ruRunsAt(body *ast.BlockStmt, ce *ast.CallExpr) token.Pos {
	bound := map[*ast.FuncLit]*ast.Ident{} // literal -> the name it is bound to
	ast.Inspect(body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.AssignStmt:
			for i, rhs := range s.Rhs {
				if lit, ok := rhs.(*ast.FuncLit); ok && i < len(s.Lhs) {
					if id, ok := s.Lhs[i].(*ast.Ident); ok {
						bound[lit] = id
					}
				}
			}
		case *ast.ValueSpec:
			for i, v := range s.Values {
				if lit, ok := v.(*ast.FuncLit); ok && i < len(s.Names) {
					bound[lit] = s.Names[i]
				}
			}
		}
		return true
	})
	callee := map[*ast.Ident]bool{} // identifiers that are the callee of a direct call
	ast.Inspect(body, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if id, ok := c.Fun.(*ast.Ident); ok {
				callee[id] = true
			}
		}
		return true
	})
	pos := ce.Pos()
	for range len(bound) + 1 {
		var def *ast.Ident
		var inner *ast.FuncLit // the innermost bound literal around pos
		for lit, id := range bound {
			if lit.Pos() <= pos && pos < lit.End() && (inner == nil || lit.Pos() > inner.Pos()) {
				inner, def = lit, id
			}
		}
		if def == nil {
			return pos
		}
		call, onlyCalled := token.NoPos, true
		ast.Inspect(body, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok || id == def || id.Name != def.Name {
				return true
			}
			if !callee[id] {
				onlyCalled = false // passed, copied, rebound, a field, or a second binding
				return true
			}
			if !call.IsValid() || id.Pos() < call {
				call = id.Pos()
			}
			return true
		})
		if !onlyCalled || !call.IsValid() {
			return pos
		}
		pos = call
	}
	return pos
}

// ruFile is one parsed non-test Go file outside package core.
type ruFile struct {
	rel  string // slash path relative to the repository root
	file *ast.File
}

// ruParseOutsideCore parses every non-test, non-generated Go file under
// server/, cli/, cmd/ and internal/, except the core family, the storage
// interface and implementations with their generated fault-injection wrapper,
// and internal/encryption (the KEK change implementation).
func ruParseOutsideCore(t *testing.T) (*token.FileSet, []ruFile) {
	t.Helper()
	root := srcpath.RepoRoot()
	skip := map[string]bool{
		"internal/storage": true, "internal/faultstorage": true, "internal/encryption": true,
		"internal/core/storage": true,
	}
	family := map[string]bool{} // files directly in it only: a subpackage is its own package
	for _, d := range srcpath.CoreFamilyDirs() {
		rel, err := filepath.Rel(root, d)
		require.NoError(t, err)
		family[filepath.ToSlash(rel)] = true
	}
	fset := token.NewFileSet()
	var files []ruFile
	for _, top := range []string{"server", "cli", "cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel := filepath.ToSlash(strings.TrimPrefix(p, root+string(filepath.Separator)))
			if d.IsDir() {
				if skip[rel] || d.Name() == "testdata" || d.Name() == "vendor" || strings.HasPrefix(d.Name(), ".") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || strings.HasSuffix(p, ".gen.go") || family[filepath.ToSlash(filepath.Dir(rel))] {
				return nil
			}
			f, err := parser.ParseFile(fset, p, nil, 0)
			if err != nil {
				return err
			}
			files = append(files, ruFile{rel: rel, file: f})
			return nil
		})
		if os.IsNotExist(err) {
			continue
		}
		require.NoError(t, err)
	}
	require.Greater(t, len(files), 300, "the repository was not found: the guard checks nothing")
	return fset, files
}

// ruEach calls fn with "<dir>.<Func>" for each top-level function in f.
func ruEach(f ruFile, fn func(key string, fd *ast.FuncDecl)) {
	dir := filepath.ToSlash(filepath.Dir(f.rel))
	for _, d := range f.file.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
			fn(dir+"."+fd.Name.Name, fd)
		}
	}
}

func TestAuditRestartUnfinished_NoAuditRowRemovalOutsideCore(t *testing.T) {
	g := guardrules.Rollout(t)
	sinks := ruStorageSinks(t)
	// A sink name that is also a *KeyorixCore method (MigrateAuditChainEncoding)
	// is read as the core call, which (a) checks where it is declared.
	_, coreFiles := lhParseCore(t)
	for _, f := range coreFiles {
		for _, d := range f.file.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv != nil && len(fd.Recv.List) == 1 &&
				ruRecvName(fd.Recv.List[0].Type) == "KeyorixCore" && sinks[fd.Name.Name] {
				t.Logf("%s is also a core method: an outside call is read as the core call", fd.Name.Name)
				delete(sinks, fd.Name.Name)
			}
		}
	}
	require.True(g, sinks["DeleteAuditLogsBefore"], "DeleteAuditLogsBefore must stay a storage-only name: the outside-core scan relies on it")
	fset, files := ruParseOutsideCore(t)
	var bad []string
	usedExempt := map[string]bool{}
	for _, f := range files {
		ruEach(f, func(key string, fd *ast.FuncDecl) {
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				var what string
				switch x := n.(type) {
				case *ast.CallExpr:
					if sinks[lhCalleeName(x)] {
						what = lhCalleeName(x)
					}
				case *ast.BasicLit:
					if x.Kind == token.STRING {
						if s, err := strconv.Unquote(x.Value); err == nil && ruDeletesAuditRows(s) {
							what = "SQL " + strconv.Quote(s)
						}
					}
				}
				if what == "" {
					return true
				}
				if _, ok := restartUnfinishedExempt["outside:"+key]; ok {
					usedExempt["outside:"+key] = true
					return true
				}
				bad = append(bad, fset.Position(n.Pos()).String()+" "+key+" -> "+what)
				return true
			})
		})
	}
	sort.Strings(bad)
	require.Empty(g, bad, "audit rows are removed only through a core function that calls %s first (ADR-134 §10.1 rule 6: "+
		"refused while a segment restart is unfinished); call core (PurgeAuditLogs) instead, or register the function with "+
		"registerRestartUnfinishedExempt in its own restart_unfinished_exempt_entry_<slug>_test.go file, citing why",
		restartUnfinishedHelper)
	ruRequireNoStaleExempt(g, "outside:", usedExempt)
}

var ruDeleteAuditSQL = regexp.MustCompile(`(?is)\b(delete\s+from|truncate(\s+table)?|drop\s+table(\s+if\s+exists)?)\s+"?audit_events\b`)

func ruDeletesAuditRows(s string) bool { return ruDeleteAuditSQL.MatchString(s) }

var ruKEKChangeName = regexp.MustCompile(`^(RotateKEKPassphrase|RewrapDEK)\w*$`)

func TestAuditRestartUnfinished_KEKChangesRunTheAuditPrepare(t *testing.T) {
	g := guardrules.Rollout(t)
	fset, files := ruParseOutsideCore(t)
	var bad []string
	usedExempt := map[string]bool{}
	checked := 0
	var prepareWith, prepare *ast.FuncDecl
	for _, f := range files {
		ruEach(f, func(key string, fd *ast.FuncDecl) {
			if strings.HasPrefix(f.rel, "internal/encryptionops/") {
				switch fd.Name.Name {
				case "prepareWith":
					prepareWith = fd
				case "prepare":
					if fd.Recv != nil && len(fd.Recv.List) == 1 && ruRecvName(fd.Recv.List[0].Type) == "auditKeyChange" {
						prepare = fd
					}
				}
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				ce, ok := n.(*ast.CallExpr)
				if !ok || !ruKEKChangeName.MatchString(lhCalleeName(ce)) {
					return true
				}
				checked++
				if strings.HasSuffix(lhCalleeName(ce), "Prepare") && len(ce.Args) > 0 {
					if last, ok := ce.Args[len(ce.Args)-1].(*ast.CallExpr); ok && lhCalleeName(last) == "prepareWith" {
						return true
					}
				}
				if _, ok := restartUnfinishedExempt["kek:"+key]; ok {
					usedExempt["kek:"+key] = true
					return true
				}
				bad = append(bad, fset.Position(ce.Pos()).String()+" "+key+" -> "+lhCalleeName(ce))
				return true
			})
		})
	}
	sort.Strings(bad)
	require.Empty(g, bad, "a KEK change outside internal/encryption must be the *Prepare variant with an encryptionops "+
		"prepareWith(...) argument, which runs core's PrepareAuditKeyTransition (refused while a segment restart is "+
		"unfinished, ADR-134 §10.2 row 20) before any key file is written; or register the function with "+
		"registerRestartUnfinishedExempt in its own restart_unfinished_exempt_entry_<slug>_test.go file, citing why")
	require.GreaterOrEqual(g, checked, 2, "fewer KEK change calls than at writing (rotate-kek, migrate-provider): the scanner broke")

	// The chain the prepareWith argument stands for.
	require.NotNil(g, prepareWith, "internal/encryptionops prepareWith not found")
	require.NotNil(g, prepare, "internal/encryptionops (auditKeyChange).prepare not found")
	require.True(g, lhFirstPos(prepareWith.Body, func(ce *ast.CallExpr) bool { return lhCalleeName(ce) == "prepare" }).IsValid(),
		"prepareWith must run the audit prepare")
	require.True(g, lhFirstPos(prepare.Body, func(ce *ast.CallExpr) bool { return lhCalleeName(ce) == "PrepareAuditKeyTransition" }).IsValid(),
		"(auditKeyChange).prepare must call core's PrepareAuditKeyTransition")
	ruRequireNoStaleExempt(g, "kek:", usedExempt)
}

func ruRecvName(e ast.Expr) string {
	if s, ok := e.(*ast.StarExpr); ok {
		e = s.X
	}
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// ruRequireNoStaleExempt fails on an exemption with the given key prefix that
// no finding used.
func ruRequireNoStaleExempt(g require.TestingT, prefix string, used map[string]bool) {
	for key := range restartUnfinishedExempt {
		if strings.HasPrefix(key, prefix) {
			require.True(g, used[key], "restartUnfinishedExempt row %q is stale: delete its entry file", key)
		}
	}
}
