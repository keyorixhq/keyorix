// post_commit_audit_discard_guard_test.go — AUDIT-FAILCLOSED-GOVERN-2 item 5
// (#4718): fails when a core function commits a state change through c.storage
// and then writes its audit row through a post-commit audit writer whose result
// it discards.
//
// That is the shape #4718 found in about forty places: the change commits on its
// own, the row is appended afterwards through c.storage, the writer's bool is
// dropped, and an audit log that refuses the row leaves a committed change with
// no record while the caller reports success. The fix is to write the row inside
// the change's transaction (withAuditedMutation, or withAuditedOrOwedMutation /
// auditedByDirection for a revocation, mutation_audit_tx.go), through an "On"
// writer bound to the transaction's audit target.
//
// What the scan recognises, stated so a reviewer can check it:
//
//   - A COMMIT is a call `<x>.storage.<M>(...)` where M is WithTransaction or
//     matches postCommitWriteVerbRe (a verb-prefix enumeration, same caveat as
//     atomicity_guard_test.go's: a write verb missing from it is invisible). Writes
//     through a transaction handle (tx.M) are inside a WithTransaction call, which
//     itself counts. Writes made by calling another core method (c.CreateFoo) do
//     not count: that method is scanned on its own.
//
//   - A POST-COMMIT AUDIT WRITER is a function of the core family whose name
//     starts with write/log/audit/emit and whose body calls emitAudit or another
//     such writer (derived by fixpoint, not listed). emitAudit writes through
//     c.storage outside any transaction and reports a refused row only through
//     its bool.
//
//   - A DISCARD is a call to a writer as a bare statement or assigned to `_`,
//     textually after the first commit in the same function. An "On" writer
//     (explicit audit target) is a discard only when an argument is
//     `<x>.auditNow()`: with a transaction's target its row is in the
//     transaction.
//
//   - A writer whose name says it records a FAILURE (Failed, Failure, Error,
//     Denied, Unavailable: writeAuditEventFailed, auditMFAFailed, ...) is not
//     the change's own row: it reports that something did not happen or went
//     wrong, so its discard is not this guard's finding.
//
// It is control-flow blind (a discard in a branch that never follows a commit is
// flagged like one that does) and name-based (a writer is resolved by bare name),
// like the other scanners in this package. It does not see a commit made through
// a storage handle held in another variable (st.CreateFoo with st := c.storage)
// or inside a helper the function calls (on main it missed
// DecideAccessReviewItem's attest, which commits through claimItemDecision), nor
// a function that writes its rows and THEN commits something that depends on
// them (ReconcileSecurityPostureSnapshot saved its snapshot after a refused
// event), nor a writer called through a function value. Measured against main
// before #4718's fixes, it reported 19 of the 21 functions this change fixed. A hit that is not a security state change, or whose row is
// deliberately best-effort, or that another session owns, is exempted by ONE file
// in docs/audit-discard-exempt.d/ (one row: key, reason, added_by, reviewed_by;
// the reviewer must differ from the author, the rule of
// exempt_ledger_review_test.go, which only discovers flat ledgers and so is
// applied here). A row that no longer matches a hit fails: delete its file.
package guards

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// postCommitWriteVerbRe decides which c.storage method names commit a change.
var postCommitWriteVerbRe = regexp.MustCompile(`^(WithTransaction|Create|Update|Delete|Assign|Unassign|Set|Remove|Add|Revoke|Insert|Upsert|Save|Mark|Record|Increment|Rotate|Restore|Purge|Prune|Archive|Grant|Link|Unlink|Replace|Put|Store|Clear|Reset|Enable|Disable|Consume|Approve|Reject|Expire|Bump|Append|Move|Rename|Transfer|Finalize|Complete|Cancel|Provision|Deprovision|Patch|Activate|Deactivate|Issue|Close|Withdraw|Acknowledge|Review|Transition|Extend|Migrate|Claim|Place|Release|Persist|Apply|Toggle)`)

// auditWriterNameRe is the name shape of an audit writer.
var auditWriterNameRe = regexp.MustCompile(`^(write|log|audit|emit)`)

// auditFailureWriterRe is the name shape of a writer that records a failure.
var auditFailureWriterRe = regexp.MustCompile(`(Failed|Failure|Error|Denied|Unavailable)`)

// auditDiscardRoot is the writer every post-commit audit row funnels through.
const auditDiscardRoot = "emitAudit"

// auditDiscardExemptDir holds one exemption file per (function, writer) key.
const auditDiscardExemptDir = "../../../docs/audit-discard-exempt.d"

type auditDiscardHit struct {
	fn, callee, file string
	commitLine       int
	discardLine      int
}

func (h auditDiscardHit) key() string { return h.fn + "#" + h.callee }

type parsedCoreFile struct {
	rel  string
	file *ast.File
}

func parseCoreFiles(t testing.TB, fset *token.FileSet, paths []string, rel func(string) string) []parsedCoreFile {
	t.Helper()
	out := make([]parsedCoreFile, 0, len(paths))
	for _, p := range paths {
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", p, err)
		}
		out = append(out, parsedCoreFile{rel: rel(p), file: f})
	}
	return out
}

// calledName is the bare name of a call: f(...) -> f, x.f(...) -> f.
func calledName(call *ast.CallExpr) string {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return fn.Name
	case *ast.SelectorExpr:
		return fn.Sel.Name
	}
	return ""
}

// deriveAuditWriters returns the post-commit audit writers of files.
func deriveAuditWriters(files []parsedCoreFile) map[string]bool {
	calls := map[string]map[string]bool{} // writer-shaped function -> names it calls
	for _, pf := range files {
		for _, d := range pf.file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil || !auditWriterNameRe.MatchString(fd.Name.Name) {
				continue
			}
			set := calls[fd.Name.Name]
			if set == nil {
				set = map[string]bool{}
				calls[fd.Name.Name] = set
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					set[calledName(call)] = true
				}
				return true
			})
		}
	}
	writers := map[string]bool{auditDiscardRoot: true}
	for changed := true; changed; {
		changed = false
		for name, callees := range calls {
			if writers[name] {
				continue
			}
			for c := range callees {
				if writers[c] {
					writers[name] = true
					changed = true
					break
				}
			}
		}
	}
	return writers
}

// funcDisplayName is "(*Recv).Name" for a method, "Name" for a function.
func funcDisplayName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return fd.Name.Name
	}
	switch r := fd.Recv.List[0].Type.(type) {
	case *ast.StarExpr:
		if id, ok := r.X.(*ast.Ident); ok {
			return "(*" + id.Name + ")." + fd.Name.Name
		}
	case *ast.Ident:
		return "(" + r.Name + ")." + fd.Name.Name
	}
	return fd.Name.Name
}

// isStorageCommit reports a call `<x>.storage.<M>(...)` with M a commit verb.
func isStorageCommit(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || !postCommitWriteVerbRe.MatchString(sel.Sel.Name) {
		return false
	}
	inner, ok := sel.X.(*ast.SelectorExpr)
	return ok && inner.Sel.Name == "storage"
}

// targetsAuditNow reports whether an argument of call is `<x>.auditNow()`.
func targetsAuditNow(call *ast.CallExpr) bool {
	for _, a := range call.Args {
		if c, ok := a.(*ast.CallExpr); ok && calledName(c) == "auditNow" {
			return true
		}
	}
	return false
}

// discardedWriterCall returns the writer call a statement discards, or nil.
func discardedWriterCall(stmt ast.Stmt, writers map[string]bool) *ast.CallExpr {
	var call *ast.CallExpr
	switch s := stmt.(type) {
	case *ast.ExprStmt:
		call, _ = s.X.(*ast.CallExpr)
	case *ast.AssignStmt:
		if len(s.Rhs) != 1 {
			return nil
		}
		for _, l := range s.Lhs {
			if id, ok := l.(*ast.Ident); !ok || id.Name != "_" {
				return nil
			}
		}
		call, _ = s.Rhs[0].(*ast.CallExpr)
	}
	if call == nil {
		return nil
	}
	name := calledName(call)
	if !writers[name] || auditFailureWriterRe.MatchString(name) {
		return nil
	}
	if strings.HasSuffix(name, "On") && !targetsAuditNow(call) {
		return nil
	}
	return call
}

// scanAuditDiscards returns every (function, writer) pair that discards a
// post-commit audit writer after a storage commit, one hit per pair (the first
// discard), sorted by key.
func scanAuditDiscards(fset *token.FileSet, files []parsedCoreFile) (hits []auditDiscardHit, writers map[string]bool, committing int) {
	writers = deriveAuditWriters(files)
	seen := map[string]bool{}
	for _, pf := range files {
		for _, d := range pf.file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil || writers[fd.Name.Name] {
				continue
			}
			firstCommit := token.NoPos
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok && isStorageCommit(call) &&
					(firstCommit == token.NoPos || call.Pos() < firstCommit) {
					firstCommit = call.Pos()
				}
				return true
			})
			if firstCommit == token.NoPos {
				continue
			}
			committing++
			name := funcDisplayName(fd)
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				stmt, ok := n.(ast.Stmt)
				if !ok || stmt.Pos() < firstCommit {
					return true
				}
				call := discardedWriterCall(stmt, writers)
				if call == nil {
					return true
				}
				h := auditDiscardHit{
					fn: name, callee: calledName(call), file: pf.rel,
					commitLine: fset.Position(firstCommit).Line, discardLine: fset.Position(call.Pos()).Line,
				}
				if !seen[h.key()] {
					seen[h.key()] = true
					hits = append(hits, h)
				}
				return true
			})
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].key() < hits[j].key() })
	return hits, writers, committing
}

// auditDiscardExemption is one docs/audit-discard-exempt.d/<file>.tsv row.
type auditDiscardExemption struct {
	key, reason, addedBy, reviewedBy, file string
}

// auditDiscardExemptFileName is the file an exemption for key must live in:
// "(*KeyorixCore).Foo#writeX" -> "KeyorixCore.Foo__writeX.tsv".
func auditDiscardExemptFileName(key string) string {
	r := strings.NewReplacer("(*", "", "(", "", ")", "", "#", "__")
	return r.Replace(key) + ".tsv"
}

// loadAuditDiscardExemptions reads every *.tsv in dir. Each file holds exactly
// one row: key, reason, added_by, reviewed_by. problems lists every malformed,
// misnamed, unreasoned or self-reviewed file.
// dir-listing-ok: ledger fragment *.tsv files under docs/audit-discard-exempt.d/
func loadAuditDiscardExemptions(t testing.TB, dir string) (map[string]auditDiscardExemption, []string) {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*.tsv"))
	if err != nil {
		t.Fatalf("listing %s: %v", dir, err)
	}
	sort.Strings(paths)
	out := map[string]auditDiscardExemption{}
	var problems []string
	for _, p := range paths {
		name := filepath.Base(p)
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("reading %s: %v", p, err)
		}
		var rows [][]string
		for line := range strings.SplitSeq(string(data), "\n") {
			if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
				continue
			}
			rows = append(rows, strings.Split(line, "\t"))
		}
		if len(rows) != 1 || len(rows[0]) != 4 {
			problems = append(problems, fmt.Sprintf("%s: want exactly one row of 4 tab-separated columns (key, reason, added_by, reviewed_by)", name))
			continue
		}
		f := rows[0]
		e := auditDiscardExemption{key: strings.TrimSpace(f[0]), reason: strings.TrimSpace(f[1]),
			addedBy: strings.TrimSpace(f[2]), reviewedBy: strings.TrimSpace(f[3]), file: name}
		if want := auditDiscardExemptFileName(e.key); want != name {
			problems = append(problems, fmt.Sprintf("%s: key %q belongs in %s", name, e.key, want))
			continue
		}
		if e.reason == "" {
			problems = append(problems, fmt.Sprintf("%s: the reason is empty", name))
		}
		if p := checkReviewed(e.addedBy, e.reviewedBy); p != "" {
			problems = append(problems, fmt.Sprintf("%s: %s", name, p))
		}
		out[e.key] = e
	}
	return out, problems
}

// auditDiscardVerdict compares hits with exemptions: the hits no file exempts,
// and the files that exempt no hit.
func auditDiscardVerdict(hits []auditDiscardHit, exempt map[string]auditDiscardExemption) (unexempted, stale []string) {
	hit := map[string]bool{}
	for _, h := range hits {
		hit[h.key()] = true
		if _, ok := exempt[h.key()]; !ok {
			unexempted = append(unexempted, fmt.Sprintf("%s (%s:%d discards the row of the commit at line %d)",
				h.key(), h.file, h.discardLine, h.commitLine))
		}
	}
	for k, e := range exempt {
		if !hit[k] {
			stale = append(stale, fmt.Sprintf("docs/audit-discard-exempt.d/%s: %s is no longer a hit (fixed, renamed or removed): delete the file", e.file, k))
		}
	}
	sort.Strings(stale)
	return unexempted, stale
}

func scanCoreAuditDiscards(t testing.TB) ([]auditDiscardHit, map[string]bool, int) {
	t.Helper()
	fset := token.NewFileSet()
	files := parseCoreFiles(t, fset, coreFamilySources(t), func(p string) string { return filepath.Base(p) })
	return scanAuditDiscards(fset, files)
}

// Floor under which a green result means the scan broke, not that the code got
// cleaner. Measured when the guard landed: 135 functions commit through
// c.storage; 78 hits on main before #4718's fixes, 56 after them, 36 once
// failure writers are excluded.
const auditDiscardMinCommittingFuncs = 100

// auditDiscardRequiredWriters must be derived as writers, or the scan resolves
// nothing and passes vacuously.
var auditDiscardRequiredWriters = []string{"emitAudit", "writeAuditEvent", "writeAuditEventFull", "writeAuditEventDiff", "auditProjectScoped"}

// TestPostCommitAuditDiscardGuard_EveryHitIsFixedOrExempt is the guard (#4718).
func TestPostCommitAuditDiscardGuard_EveryHitIsFixedOrExempt(t *testing.T) {
	g := guardrules.Rollout(t)
	hits, writers, committing := scanCoreAuditDiscards(g)
	if committing < auditDiscardMinCommittingFuncs {
		g.Fatalf("only %d core functions commit through c.storage (floor %d): the commit matcher broke", committing, auditDiscardMinCommittingFuncs)
	}
	for _, w := range auditDiscardRequiredWriters {
		if !writers[w] {
			g.Errorf("%s is no longer derived as a post-commit audit writer: the writer derivation broke", w)
		}
	}
	exempt, problems := loadAuditDiscardExemptions(g, auditDiscardExemptDir)
	for _, p := range problems {
		g.Errorf("docs/audit-discard-exempt.d: %s", p)
	}
	unexempted, _ := auditDiscardVerdict(hits, exempt)
	if len(unexempted) > 0 {
		g.Errorf("%d function(s) commit a change through c.storage and then discard the result of a post-commit "+
			"audit writer (#4718): an audit log that refuses the row leaves the change standing and reported as "+
			"successful. Move the change and its row into withAuditedMutation (withAuditedOrOwedMutation for a "+
			"revocation) with the writer's On variant on the transaction's target, or check the writer's result. "+
			"Only a change that is not security state, or a row that is deliberately best-effort, gets a file in "+
			"docs/audit-discard-exempt.d/ (see its README.md):\n  %s", len(unexempted), strings.Join(unexempted, "\n  "))
	}
}

// TestPostCommitAuditDiscardGuard_NoStaleExemption: every exemption file must
// still pardon a hit, so a fixed site's file cannot outlive the fix and pardon
// whatever the name comes to mean (R1.18).
func TestPostCommitAuditDiscardGuard_NoStaleExemption(t *testing.T) {
	g := guardrules.Rollout(t)
	hits, _, _ := scanCoreAuditDiscards(g)
	exempt, _ := loadAuditDiscardExemptions(g, auditDiscardExemptDir)
	if len(exempt) == 0 {
		g.Fatalf("no exemption files read from %s: wrong path", auditDiscardExemptDir)
	}
	_, stale := auditDiscardVerdict(hits, exempt)
	for _, s := range stale {
		g.Errorf("%s", s)
	}
}

// TestPostCommitAuditDiscardGuard_Calibration: the scanner flags the planted
// discards and only them, and the ledger rules flag a stale, self-reviewed,
// misnamed and unreasoned file, over a synthetic package.
func TestPostCommitAuditDiscardGuard_Calibration(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"core/audit.go": `package core
type auditTarget struct{}
type KeyorixCore struct{ storage st }
type st interface{ CreateThing() error; DeleteThing() error; SetThing() error }
func (c *KeyorixCore) emitAudit() bool { return true }
func (c *KeyorixCore) emitAuditOn(tgt auditTarget) bool { return c.emitAudit() }
func (c *KeyorixCore) auditNow() auditTarget { return auditTarget{} }
func (c *KeyorixCore) writeAuditEventFull() bool { return c.emitAudit() }
func (c *KeyorixCore) writeAuditEventFullOn(tgt auditTarget) bool { return c.emitAuditOn(tgt) }
func (c *KeyorixCore) writeAuditEventFailed() { c.emitAudit() }
func (c *KeyorixCore) withAuditedMutation(fn func(tx st, tgt auditTarget) error) error { return nil }
`,
		"core/ops.go": `package core
func (c *KeyorixCore) Bad() error { _ = c.storage.CreateThing(); c.writeAuditEventFull(); return nil }
func (c *KeyorixCore) BadBlank() { _ = c.storage.DeleteThing(); _ = c.writeAuditEventFull() }
func (c *KeyorixCore) BadOnNow() { _ = c.storage.SetThing(); c.writeAuditEventFullOn(c.auditNow()) }
func (c *KeyorixCore) GoodTx() error {
	return c.withAuditedMutation(func(tx st, tgt auditTarget) error { _ = tx.CreateThing(); c.writeAuditEventFullOn(tgt); return nil })
}
func (c *KeyorixCore) GoodChecked() bool { _ = c.storage.CreateThing(); return c.writeAuditEventFull() }
func (c *KeyorixCore) FailureRow() { _ = c.storage.CreateThing(); c.writeAuditEventFailed() }
func (c *KeyorixCore) AuditFirst() { c.writeAuditEventFull(); _ = c.storage.CreateThing() }
`,
		"exempt/KeyorixCore.Bad__writeAuditEventFull.tsv":        "(*KeyorixCore).Bad#writeAuditEventFull\tplanted\tA\tB\n",
		"exempt/KeyorixCore.Gone__writeAuditEventFull.tsv":       "(*KeyorixCore).Gone#writeAuditEventFull\tstale\tA\tB\n",
		"exempt/KeyorixCore.BadBlank__writeAuditEventFull.tsv":   "(*KeyorixCore).BadBlank#writeAuditEventFull\tself\tA\ta\n",
		"exempt/wrong-name.tsv":                                  "(*KeyorixCore).BadOnNow#writeAuditEventFullOn\tmisnamed\tA\tB\n",
		"exempt/KeyorixCore.AuditFirst__writeAuditEventFull.tsv": "(*KeyorixCore).AuditFirst#writeAuditEventFull\t\tA\tB\n",
		"exempt/README.md":                                       "not a row\n",
	})
	fset := token.NewFileSet()
	files := parseCoreFiles(t, fset, []string{filepath.Join(root, "core", "audit.go"), filepath.Join(root, "core", "ops.go")},
		func(p string) string { return filepath.Base(p) })
	hits, _, committing := scanAuditDiscards(fset, files)
	var keys []string
	for _, h := range hits {
		keys = append(keys, h.key())
	}
	want := []string{"(*KeyorixCore).Bad#writeAuditEventFull", "(*KeyorixCore).BadBlank#writeAuditEventFull", "(*KeyorixCore).BadOnNow#writeAuditEventFullOn"}
	if strings.Join(keys, ",") != strings.Join(want, ",") {
		t.Fatalf("scanner hits = %v, want %v", keys, want)
	}
	if committing != 6 {
		t.Fatalf("committing functions = %d, want 6 (every planted function but GoodTx)", committing)
	}

	exempt, problems := loadAuditDiscardExemptions(t, filepath.Join(root, "exempt"))
	joined := strings.Join(problems, "\n")
	for _, frag := range []string{
		"BadBlank__writeAuditEventFull.tsv: reviewed_by",
		"wrong-name.tsv: key \"(*KeyorixCore).BadOnNow#writeAuditEventFullOn\" belongs in KeyorixCore.BadOnNow__writeAuditEventFullOn.tsv",
		"AuditFirst__writeAuditEventFull.tsv: the reason is empty",
	} {
		if !strings.Contains(joined, frag) {
			t.Errorf("ledger problems do not report %q:\n%s", frag, joined)
		}
	}
	unexempted, stale := auditDiscardVerdict(hits, exempt)
	if len(unexempted) != 1 || !strings.HasPrefix(unexempted[0], "(*KeyorixCore).BadOnNow#") {
		t.Errorf("unexempted = %v, want only BadOnNow (its file is misnamed)", unexempted)
	}
	staleJoined := strings.Join(stale, "\n")
	for _, k := range []string{"KeyorixCore.Gone__writeAuditEventFull.tsv", "KeyorixCore.AuditFirst__writeAuditEventFull.tsv"} {
		if !strings.Contains(staleJoined, k) {
			t.Errorf("stale rows do not include %s:\n%s", k, staleJoined)
		}
	}
	if strings.Contains(staleJoined, "KeyorixCore.Bad__") {
		t.Errorf("a row that still matches a hit was reported stale:\n%s", staleJoined)
	}
}
