package guards

// audit_bare_write_guard_test.go — AUDIT-DISCARDED-RESULT-1 (#4718): every
// writeAuditEventFull / writeAuditEventDiff call in the core family whose bool
// result is discarded carries, on the line directly above it, a marker saying
// why the row may be best-effort:
//
//	// audit-best-effort: <reason>
//
// Inline, not a hand-kept list (single_file_allowlist_guard_test.go,
// guard-rollout-contract.md rule 3): a PR that adds, moves or removes a call
// carries its own justification. A site in code another session owns, which this
// guard's PR may not edit, has a row in testdata/audit_bare_write_owned.d/ instead
// (one file per function, README there); its owner deletes the row with the fix.
//
// writeAuditEventFull/Diff write outside any transaction and report a refused row only through that bool, so a discarded result is a row
// that can be lost while its caller reports success.
//
// TestPostCommitAuditDiscardGuard (post_commit_audit_discard_guard_test.go)
// flags a discard only after a visible c.storage.<CommitVerb> in the same
// function; a change committed through a helper (runOwedAuditMutation,
// consumeRecoveryCodeAndApply, refreshStorageCall, ...) was invisible to it, and
// about forty such sites survived. This guard is commit-blind: it flags every
// discard, and a site that is not best-effort is fixed by writing its row
// through the change's own transaction (withAuditedMutation,
// runOwedAuditMutation, withAuditedOrOwedMutation) or by acting on the bool.
//
// What it does not check: a discard of another writer (writeAuditEvent, the
// writeAuditEventFullOn family inside a transaction, the failure writers), and a
// call through a function value. writeAuditEvent is the void wrapper and its
// own call is marked; its callers are the post-commit guard's business.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// auditBareWriters are the non-transactional writers whose result is the only
// signal of a refused row.
var auditBareWriters = map[string]bool{"writeAuditEventFull": true, "writeAuditEventDiff": true}

// auditBareWriteMarker, in the comment directly above a discarded call, is the
// reason its row may be lost without failing the operation (a summary of per-item
// rows that each commit with their item, a refusal or detection that commits
// nothing, a read-path record, or a site another session owns).
const auditBareWriteMarker = "audit-best-effort:"

// auditBareOwnedDir holds one row per function whose discarded calls are owned
// by another session: "file.go|func<TAB>reason".
const auditBareOwnedDir = "testdata/audit_bare_write_owned.d"

// auditBareOwnedFileName is the file a key's row must live in.
func auditBareOwnedFileName(key string) string {
	r := strings.NewReplacer("|", "__", "(*", "", "(", "", ")", "")
	return r.Replace(key) + ".tsv"
}

// loadAuditBareOwned reads auditBareOwnedDir: key -> reason.
// dir-listing-ok: lists this guard's own per-entry exemption files, not core sources
func loadAuditBareOwned(t testing.TB, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".tsv") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G304 -- fixed testdata directory
		if err != nil {
			t.Fatal(err)
		}
		key, reason, ok := strings.Cut(strings.TrimSpace(string(data)), "\t")
		switch {
		case !ok || strings.Contains(reason, "\n") || strings.TrimSpace(reason) == "":
			t.Errorf("%s/%s: want exactly one row \"file.go|func<TAB>reason\"", auditBareOwnedDir, e.Name())
		case auditBareOwnedFileName(key) != e.Name():
			t.Errorf("%s/%s: row key %q belongs in %s", auditBareOwnedDir, e.Name(), key, auditBareOwnedFileName(key))
		default:
			out[key] = reason
		}
	}
	return out
}

// parseAuditBareFiles is parseCoreFiles keeping comments: the markers are
// comments.
func parseAuditBareFiles(t testing.TB, fset *token.FileSet, paths []string, rel func(string) string) []parsedCoreFile {
	t.Helper()
	out := make([]parsedCoreFile, 0, len(paths))
	for _, p := range paths {
		f, err := parser.ParseFile(fset, p, nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("parse %s: %v", p, err)
		}
		out = append(out, parsedCoreFile{rel: rel(p), file: f})
	}
	return out
}

type auditBareHit struct {
	key    string // "file.go|func"
	line   int
	marked bool
}

// auditBareMarker is one auditBareWriteMarker comment.
type auditBareMarker struct {
	file   string
	line   int // the line the marker covers: the one after its comment group
	reason string
	used   bool
}

// bareAuditWriteCall returns the writer call stmt discards, or nil.
func bareAuditWriteCall(stmt ast.Stmt) *ast.CallExpr {
	var call *ast.CallExpr
	switch s := stmt.(type) {
	case *ast.GoStmt:
		call = s.Call
	case *ast.DeferStmt:
		call = s.Call
	default:
		call = discardedWriterCall(stmt, auditBareWriters)
	}
	if call == nil || !auditBareWriters[calledName(call)] {
		return nil
	}
	return call
}

// scanAuditBareWrites returns every discarded writeAuditEventFull/Diff call in
// files (marked when an auditBareWriteMarker comment group ends on the line above
// its statement) and every marker.
func scanAuditBareWrites(fset *token.FileSet, files []parsedCoreFile) ([]auditBareHit, []*auditBareMarker) {
	var hits []auditBareHit
	var markers []*auditBareMarker
	for _, pf := range files {
		byLine := map[int]*auditBareMarker{}
		for _, cg := range pf.file.Comments {
			for _, c := range cg.List {
				if _, reason, ok := strings.Cut(c.Text, auditBareWriteMarker); ok {
					m := &auditBareMarker{file: pf.rel, line: fset.Position(cg.End()).Line + 1, reason: strings.TrimSpace(reason)}
					byLine[m.line] = m
					markers = append(markers, m)
				}
			}
		}
		for _, d := range pf.file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			key := pf.rel + "|" + funcDisplayName(fd)
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				stmt, ok := n.(ast.Stmt)
				if !ok || bareAuditWriteCall(stmt) == nil {
					return true
				}
				line := fset.Position(stmt.Pos()).Line
				m := byLine[line]
				if m != nil {
					m.used = true
				}
				hits = append(hits, auditBareHit{key: key, line: line, marked: m != nil && m.reason != ""})
				return true
			})
		}
	}
	return hits, markers
}

// checkAuditBareWrites reports every unmarked bare call, every marker without a
// reason and every marker that covers no bare call.
func checkAuditBareWrites(g testing.TB, hits []auditBareHit, markers []*auditBareMarker, owned map[string]string) {
	g.Helper()
	ownedUsed := map[string]bool{}
	for _, h := range hits {
		if _, ok := owned[h.key]; ok {
			ownedUsed[h.key] = true
			continue
		}
		if !h.marked {
			g.Errorf("%s:%d: writeAuditEventFull/Diff result discarded (#4718): write the row in the change's own "+
				"transaction (withAuditedMutation / runOwedAuditMutation / withAuditedOrOwedMutation) or act on the bool; "+
				"a deliberately best-effort row gets a \"// %s <reason>\" comment on the line above", h.key, h.line, auditBareWriteMarker)
		}
	}
	for _, m := range markers {
		switch {
		case !m.used:
			g.Errorf("%s:%d: %s marker covers no discarded writeAuditEventFull/Diff call on the next line: delete it", m.file, m.line-1, auditBareWriteMarker)
		case m.reason == "":
			g.Errorf("%s:%d: %s marker has no reason", m.file, m.line-1, auditBareWriteMarker)
		}
	}
	for key := range owned {
		if !ownedUsed[key] {
			g.Errorf("%s/%s: %s has no discarded writeAuditEventFull/Diff call any more: delete the file", auditBareOwnedDir, auditBareOwnedFileName(key), key)
		}
	}
}

func TestAuditBareWriteGuard(t *testing.T) {
	g := guardrules.Rollout(t)
	fset := token.NewFileSet()
	files := parseAuditBareFiles(t, fset, coreFamilySources(t), srcpath.CoreFamilyRel)
	hits, markers := scanAuditBareWrites(fset, files)
	checkAuditBareWrites(g, hits, markers, loadAuditBareOwned(t, auditBareOwnedDir))
}

// TestAuditBareWriteGuard_CatchesMutants: bare calls added to a copy of a real
// core file are flagged in every statement shape the guard claims; a checked call
// and a marked call are not; a marker without a reason and a marker that covers
// no bare call are flagged, and so is an owned row whose function has none. The
// file's own marked call stays accepted.
func TestAuditBareWriteGuard_CatchesMutants(t *testing.T) {
	var envClone string
	for _, p := range coreFamilySources(t) {
		if srcpath.CoreFamilyRel(p) == "env_clone.go" {
			envClone = p
		}
	}
	if envClone == "" {
		t.Fatal("env_clone.go not found in the core family")
	}
	original, err := os.ReadFile(envClone) // #nosec G304 -- a core family source path
	if err != nil {
		t.Fatal(err)
	}
	mutant := string(original) + `
func (c *KeyorixCore) mutantBare(ctx context.Context) {
	c.writeAuditEventFull(ctx, "x", nil, nil, nil, "", "")
	_ = c.writeAuditEventDiff(ctx, "x", nil, nil, nil, "", "", "")
	defer c.writeAuditEventFull(ctx, "x", nil, nil, nil, "", "")
	go c.writeAuditEventFull(ctx, "x", nil, nil, nil, "", "")
	func() { c.writeAuditEventFull(ctx, "x", nil, nil, nil, "", "") }()
	// audit-best-effort:
	c.writeAuditEventFull(ctx, "x", nil, nil, nil, "", "")
}

func (c *KeyorixCore) mutantAccepted(ctx context.Context) bool {
	// audit-best-effort: a summary row, on purpose
	c.writeAuditEventFull(ctx, "x", nil, nil, nil, "", "")
	if !c.writeAuditEventFull(ctx, "x", nil, nil, nil, "", "") {
		return false
	}
	// audit-best-effort: stray, nothing below is discarded
	ok := c.writeAuditEventDiff(ctx, "x", nil, nil, nil, "", "", "")
	return ok
}
`
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"env_clone.go": mutant})
	fset := token.NewFileSet()
	files := parseAuditBareFiles(t, fset, []string{filepath.Join(dir, "env_clone.go")}, filepath.Base)
	hits, markers := scanAuditBareWrites(fset, files)

	rec := &auditBareRecorder{TB: t}
	owned := map[string]string{"env_clone.go|(*KeyorixCore).gone": "a row whose function has no bare call"}
	checkAuditBareWrites(rec, hits, markers, owned)
	var bare, noReason, stray, staleOwned, other int
	for _, m := range rec.msgs {
		switch {
		case strings.Contains(m, "mutantBare:") && strings.Contains(m, "result discarded"):
			bare++
		case strings.Contains(m, "marker has no reason"):
			noReason++
		case strings.Contains(m, "marker covers no discarded"):
			stray++
		case strings.Contains(m, "(*KeyorixCore).gone has no discarded"):
			staleOwned++
		default:
			other++
		}
	}
	// Six unmarked or reason-less bare calls in mutantBare (expression, _ =, defer,
	// go, closure, empty marker), one empty marker, one stray marker, one stale
	// owned row; nothing from mutantAccepted or from env_clone.go's own marked call.
	if bare != 6 || noReason != 1 || stray != 1 || staleOwned != 1 || other != 0 {
		t.Errorf("want 6 bare, 1 reason-less marker, 1 stray marker, 1 stale owned row, nothing else; got %d/%d/%d/%d/%d: %q",
			bare, noReason, stray, staleOwned, other, rec.msgs)
	}
}

// auditBareRecorder collects Errorf findings instead of failing.
type auditBareRecorder struct {
	testing.TB
	msgs []string
}

func (r *auditBareRecorder) Helper() {}
func (r *auditBareRecorder) Errorf(format string, args ...any) {
	r.msgs = append(r.msgs, fmt.Sprintf(format, args...))
}
