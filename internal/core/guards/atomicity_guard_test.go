// atomicity_guard_test.go — Session O's O5 repo guard: fails when a non-test
// function in internal/core makes 2+ storage writes (either c.storage.<Write>
// calls, or calls to OTHER *KeyorixCore write methods — the shape O1's
// blind-spot sweep found SetUserRoles in, invisible to a storage-only scan)
// outside a WithTransaction closure, and is not listed in
// docs/atomicity-exempt.tsv with a reviewed class and reason.
//
// This is the coordinator's txscan (scratch/txscan/main.go) and its
// corescan sibling (built during O1, not checked in), turned into a
// permanent CI-enforced guard instead of a one-off scan. Like txscan, this
// is an AST walk with no control-flow awareness: a function with two
// matching calls on MUTUALLY EXCLUSIVE branches (an if/else, a switch) is
// flagged exactly the same as one with a true sequential multi-write — O1's
// triage found this is common (11 of the original 32 txscan hits). A human
// must classify each hit; this guard only enforces that every hit HAS been
// classified and stays classified as the code changes.
//
// Session O follow-up (2026-09-29): the coordinator's second scanner,
// scratch/txscan2, adds two more checks folded in below:
//   - TestAtomicityGuard_TransactionEscape (ESCAPE): a <x>.storage.<call>
//     INSIDE a WithTransaction closure escapes the rollback (and risks a
//     SQLite single-connection deadlock) — always an error, never exempt.
//   - TestAtomicityGuard_AuditBeforeWrite (AUDIT-BEFORE-WRITE): a SUCCESS
//     audit event (writeAuditEvent/writeAuditEventFull/Log<X> that is not a
//     *Denied, writeAuditEventFailed or writeAuditEventFailedFull call) that
//     textually precedes a later
//     storage write in the same function must move after the write/commit,
//     or be listed in docs/atomicity-exempt.tsv (keyed "AUDIT:<fn>" to stay
//     distinct from the write-count exemptions above, since the same
//     function can legitimately need both kinds of entry for different
//     reasons) with a reason. Denial/failure events are exempt by
//     construction (their whole point is reporting that nothing happened).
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
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// atomicityWriteVerbRe decides which called method names count as writes. It is
// an ENUMERATION, with an enumeration's failure mode: a write verb missing from
// it makes the call invisible, and a function whose SECOND write uses such a
// verb silently drops below this guard's 2-write threshold and is never flagged.
//
// HOW THE LIST WAS ESTABLISHED COMPLETE (ORACLE-A-1, 2026-10-05), rather than
// extended one verb at a time: every distinct method name called as
// `c.storage.X(...)` or `c.X(...)` anywhere in internal/core's non-test,
// non-generated files was extracted (454 names), the names this regex already
// matches were subtracted, read-shaped prefixes (Get/List/Count/Is/Has/Load/
// Resolve/Require/Check/Verify/...) were subtracted, and the 23-name remainder
// was read individually. Re-run that derivation rather than guessing if a new
// write family appears.
//
// ADDED by that pass, each verified against a real mutator before being added
// (not from the prefix reading like a write):
//
//	Suspend    -- SuspendUser -> setAccountState, which "persists a new account
//	              state and writes an audit event". This was the live gap: it
//	              made (*KeyorixCore).MigrateUserToMachine show only ONE write
//	              (CreateMachineIdentity) instead of two, so it sat below the
//	              threshold and was never flagged despite committing an identity
//	              and then suspending a user in two separate transactions. That
//	              function is now atomic (#2867), so it needs no ledger row and
//	              this guard correctly does not flag it -- the verb is kept
//	              because the next function to pair a Suspend with another write
//	              should be caught, not invisible.
//	Transition -- TransitionMachineIdentityState / TransitionSecretStatus /
//	              TransitionProjectMembershipState / TransitionDynamicSecretConfigDisabled,
//	              the conditional-UPDATE state-write primitives CLAUDE.md calls
//	              load-bearing. No function trips it today; added so the first
//	              one that pairs two of them outside a transaction is caught.
//	Prune      -- PruneLoginAttempts / PruneMFAStepUpGrants / PrunePasswordHistory,
//	              deletes on storage.Storage. Also trips nothing today.
//
// DELIBERATELY NOT ADDED, both confirmed read-only despite a write-shaped
// prefix -- adding either would make this guard flag functions that write
// nothing, which is a weakening by noise:
//
//	Reauthorize -- ReauthorizeImpersonation only calls GetUser and GetSession.
//	Attest      -- AttestAccessReviewGrant's own doc: "It changes no state --
//	               the access_review.attested event is the evidence". An
//	               audit-only write is not business state, and audit ordering
//	               has its own `AUDIT:` namespace in the ledger.
//
// STILL UNVERIFIED, left out on purpose so nothing here is unconfirmed: Reserve,
// Release, Reconcile, Resume, Acknowledge, Copy, Migrate, BulkRevoke (and the
// Generate* family, which may or may not persist). Each is plausibly a write,
// none currently makes a function reach two, and the Reauthorize/Attest pair
// above is why they are not added on the strength of the prefix alone.
var atomicityWriteVerbRe = regexp.MustCompile(`^(Create|Update|Delete|Assign|Unassign|Set|Remove|Add|Revoke|Insert|Upsert|Save|Mark|Record|Increment|Rotate|Restore|Purge|Archive|Grant|Link|Unlink|Replace|Put|Store|Clear|Reset|Enable|Disable|Lock|Unlock|Consume|Approve|Reject|Expire|Touch|Bump|Append|Move|Rename|Transfer|Finalize|Complete|Cancel|Provision|Deprovision|Patch|Activate|Deactivate|Issue|Open|Close|Withdraw|Suspend|Transition|Prune)`)

type atomicityHit struct {
	fn     string // "(*KeyorixCore).Foo"
	file   string // basename, e.g. "project_members.go"
	writes []string
	// viaHelper: the function reaches 2 writes only by counting calls into
	// package-local helpers (atomicity_helpers_test.go), i.e. the scan before the
	// helper widening did not report it.
	viaHelper bool
	// widened: the receiver or file is outside what the pre-widening scan covered
	// (atomicity_receivers_test.go): reported through guardrules.Rollout, not blocking.
	widened bool
}

// scanAtomicityHits walks every non-test, non-generated *.go file of the core
// family (internal/core and the packages extracted from it, ADR-121; not other
// subpackages — storage/, ports/, rules/ have their own concerns) for funcs on *KeyorixCore or *AnomalyDetector with 2+
// storage-write or core-to-core-write calls outside WithTransaction.
func scanAtomicityHits(t *testing.T, files []string) []atomicityHit {
	t.Helper()
	var hits []atomicityHit
	fset := token.NewFileSet()
	helpers := loadAtomicityHelpers(t, files)
	recvs := atomicityReceivers(t, files)
	for _, p := range files {
		name := srcpath.CoreFamilyRel(p)
		if strings.Contains(filepath.Base(p), "generated") {
			continue
		}
		f, perr := parser.ParseFile(fset, p, nil, 0)
		if perr != nil {
			t.Fatalf("atomicity guard: cannot parse %s: %v", p, perr)
		}
		dir := filepath.Dir(p)
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			recvType, ident, field, ok := atomicityRecvOf(fd, recvs[dir])
			if !ok {
				// A free function of a widened root that is handed a storage.Storage
				// writes through that parameter (server/admin is mostly such functions).
				if ident = atomicityStorageParam(fd); ident == "" || !atomicityInWidenedRoot(p) {
					continue
				}
				recvType, field = "", ""
			}
			var writes []string
			var walk func(n ast.Node, inTx bool)
			walk = func(n ast.Node, inTx bool) {
				ast.Inspect(n, func(m ast.Node) bool {
					call, ok := m.(*ast.CallExpr)
					if !ok {
						return true
					}
					// A package-local helper that writes, handed the core's own storage
					// (atomicity_helpers_test.go): one write outside any transaction.
					if h := helperWriteCall(call, dir, helpers, ident, field); h != "" {
						if !inTx {
							writes = append(writes, fmt.Sprintf("helper %s@%d", h, fset.Position(call.Pos()).Line))
						}
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					if sel.Sel.Name == "WithTransaction" {
						walk(sel.X, inTx)
						for _, a := range call.Args {
							walk(a, true)
						}
						return false
					}
					if inTx {
						return true
					}
					// c.storage.<Write>(...)
					if inner, ok := sel.X.(*ast.SelectorExpr); ok && inner.Sel.Name == field {
						if atomicityWriteVerbRe.MatchString(sel.Sel.Name) {
							writes = append(writes, fmt.Sprintf("storage.%s@%d", sel.Sel.Name, fset.Position(call.Pos()).Line))
						}
						return true
					}
					// c.<Write>(...) — core-to-core write call (the SetUserRoles shape).
					if id, ok := sel.X.(*ast.Ident); ok && id.Name == ident {
						if atomicityWriteVerbRe.MatchString(sel.Sel.Name) {
							writes = append(writes, fmt.Sprintf("%s@%d", sel.Sel.Name, fset.Position(call.Pos()).Line))
						}
					}
					return true
				})
			}
			walk(fd.Body, false)
			if len(writes) >= 2 {
				direct := 0
				for _, w := range writes {
					if !strings.HasPrefix(w, "helper ") {
						direct++
					}
				}
				hits = append(hits, atomicityHit{
					fn:        atomicityFnKey(p, recvType, fd.Name.Name),
					file:      name,
					writes:    writes,
					viaHelper: direct < 2,
					widened:   atomicityWidened(recvType, ident),
				})
			}
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].fn < hits[j].fn })
	return hits
}

// loadAtomicityExemptions reads docs/atomicity-exempt.tsv (function\tclass\treason,
// '#'-prefixed lines and blank lines ignored) into a set of exempted function names.
func loadAtomicityExemptions(t *testing.T, path string) map[string]bool {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("atomicity guard: cannot read %s: %v", path, err)
	}
	out := map[string]bool{}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 3 {
			t.Fatalf("atomicity guard: %s:%d: expected 3 tab-separated fields (function, class, reason), got %d: %q", path, i+1, len(fields), line)
		}
		// A duplicate key is rejected, not merged. Both readers of this ledger
		// key on the function name and keep the LAST row, so a second plain row
		// for an already-listed function silently RECLASSIFIES it -- and for a
		// class-B function that breaks the oracle exemption resting on that class
		// (server/faultops TestConsumeFirstExemptions_MatchAtomicityLedger
		// requires B, and would start failing, or worse pass against the wrong
		// row). A function needing a second, independent classification uses a
		// key namespace instead ("AUDIT:", "JIT:" -- see the file's header).
		if out[fields[0]] {
			t.Fatalf("atomicity guard: %s:%d: duplicate entry for %q. Two rows for one function silently "+
				"reclassify it in every reader of this ledger; give the second one its own key namespace "+
				"(e.g. \"JIT:%s\") so it documents without shadowing", path, i+1, fields[0], fields[0])
		}
		out[fields[0]] = true
	}
	return out
}

// TestAtomicityGuard_UnclassifiedMultiWriteFunction is Session O's O5 guard:
// every internal/core function with 2+ storage/core writes outside
// WithTransaction must be a reviewed, reasoned entry in
// docs/atomicity-exempt.tsv. A hit with no entry is either a genuine new
// atomicity bug (fix it) or a function that needs its class/reason recorded
// (classify it per SESSION-O's A/B/C/D rubric and add the line) — never
// silently ignored.
func TestAtomicityGuard_UnclassifiedMultiWriteFunction(t *testing.T) {
	g := guardrules.Rollout(t)
	hits := scanAtomicityHits(t, atomicitySources(t))
	exempt := loadAtomicityExemptions(t, "../../../docs/atomicity-exempt.tsv")

	var unclassified, viaHelper, widened []string
	for _, h := range hits {
		if exempt[h.fn] {
			continue
		}
		line := fmt.Sprintf("%s (%s): %s", h.fn, h.file, strings.Join(h.writes, ", "))
		if h.widened {
			widened = append(widened, line)
		} else if h.viaHelper {
			viaHelper = append(viaHelper, line)
		} else {
			unclassified = append(unclassified, line)
		}
	}
	if len(unclassified) > 0 {
		t.Fatalf("atomicity guard: %d function(s) with 2+ storage/core writes outside WithTransaction have no "+
			"reviewed entry in docs/atomicity-exempt.tsv. Classify each per SESSION-O's A/B/C/D rubric (A: wrap "+
			"in one transaction, don't exempt; B/C/D: add a line to docs/atomicity-exempt.tsv with the class and "+
			"a one-line reason). Unclassified:\n  %s", len(unclassified), strings.Join(unclassified, "\n  "))
	}
	if len(widened) > 0 {
		g.Errorf("atomicity guard: %d function(s) on a receiver or in a package the guard started walking in #5334 "+
			"(any type holding a storage.Storage, a receiver variable other than c, internal/core subpackages, "+
			"server/admin) make 2+ storage/core writes outside WithTransaction and have no reviewed entry in "+
			"docs/atomicity-exempt.tsv. Classify as above. Unclassified:\n  %s",
			len(widened), strings.Join(widened, "\n  "))
	}
	if len(viaHelper) > 0 {
		g.Errorf("atomicity guard: %d function(s) reach 2+ writes outside WithTransaction only through calls "+
			"into package-local helpers (helper <name>, see atomicity_helpers_test.go) and have no reviewed "+
			"entry in docs/atomicity-exempt.tsv. Classify as above. Unclassified:\n  %s",
			len(viaHelper), strings.Join(viaHelper, "\n  "))
	}
}

func atomicityExprStr(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return "*" + atomicityExprStr(t.X)
	case *ast.Ident:
		return t.Name
	}
	return "?"
}

// escapeHit is one <x>.storage.<call> found inside a WithTransaction closure.
type escapeHit struct {
	file, fn string
	line     int
	call     string
	widened  bool
}

// scanEscapeHits walks every non-test, non-generated *.go file directly under
// internal/core for a WithTransaction call whose closure body contains a
// <x>.storage.<call> — a write escaping the transaction it appears to be
// inside (never rolled back with the rest; on SQLite's single-connection
// pool, a second connection acquired for the escaping call while the first
// is mid-transaction can deadlock). A nested WithTransaction call on the
// SAME tx handle (a savepoint) is fine and not flagged — this only matches
// a literal `.storage.` selector, which a correctly-written closure never
// uses (it uses the `tx` parameter).
func scanEscapeHits(t *testing.T, files []string) []escapeHit {
	t.Helper()
	var hits []escapeHit
	fset := token.NewFileSet()
	recvs := atomicityReceivers(t, files)
	for _, p := range files {
		name := srcpath.CoreFamilyRel(p)
		if strings.Contains(filepath.Base(p), "generated") {
			continue
		}
		f, perr := parser.ParseFile(fset, p, nil, 0)
		if perr != nil {
			t.Fatalf("atomicity guard: cannot parse %s: %v", p, perr)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			if fd.Recv == nil { // a free function of a widened root (atomicity_free_functions_test.go)
				if h := freeFunctionHandle(p, fd); h != "" {
					hits = append(hits, freeFunctionEscapes(fset, fd, h, name, atomicityFnKey(p, "", fd.Name.Name))...)
				}
				continue
			}
			recvType, ident, field, ok := atomicityRecvOf(fd, recvs[filepath.Dir(p)])
			if !ok {
				continue
			}
			fnName := atomicityFnKey(p, recvType, fd.Name.Name)
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "WithTransaction" {
					return true
				}
				for _, a := range call.Args {
					fl, ok := a.(*ast.FuncLit)
					if !ok {
						continue
					}
					ast.Inspect(fl.Body, func(m ast.Node) bool {
						c2, ok := m.(*ast.CallExpr)
						if !ok {
							return true
						}
						s2, ok := c2.Fun.(*ast.SelectorExpr)
						if !ok {
							return true
						}
						if inner, ok := s2.X.(*ast.SelectorExpr); ok && inner.Sel.Name == field {
							hits = append(hits, escapeHit{
								file: name, fn: fnName, line: fset.Position(c2.Pos()).Line,
								call:    fmt.Sprintf("%s.%s.%s", atomicityExprStr(inner.X), field, s2.Sel.Name),
								widened: atomicityWidened(recvType, ident),
							})
						}
						return true
					})
				}
				return true
			})
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].fn < hits[j].fn })
	return hits
}

// TestAtomicityGuard_TransactionEscape is Session O follow-up's ESCAPE check
// (scratch/txscan2): NEVER exempt — a storage call escaping its own
// WithTransaction closure is always a bug (it isn't rolled back with
// everything else, and can deadlock SQLite's single connection), so there is
// no reviewed-and-safe version of this to list in the exempt TSV. Fix the
// call site (use the `tx` parameter) instead.
func TestAtomicityGuard_TransactionEscape(t *testing.T) {
	g := guardrules.Rollout(t)
	hits := scanEscapeHits(t, atomicitySources(t))
	var lines, widened []string
	for _, h := range hits {
		line := fmt.Sprintf("%s (%s:%d): %s", h.fn, h.file, h.line, h.call)
		if h.widened {
			widened = append(widened, line)
		} else {
			lines = append(lines, line)
		}
	}
	if len(widened) > 0 {
		// Report-only until the first green nightly (#5334): same defect, receivers the
		// guard did not walk before. Not exemptable either.
		g.Errorf("atomicity guard: %d storage call(s) escape their own WithTransaction closure on a receiver or "+
			"in a package walked since #5334. Use the tx parameter. Escapes:\n  %s", len(widened), strings.Join(widened, "\n  "))
	}
	if len(lines) == 0 {
		return
	}
	t.Fatalf("atomicity guard: %d storage call(s) escape their own WithTransaction closure -- never rolled "+
		"back with the rest of the transaction, and a real deadlock risk on SQLite's single connection. This "+
		"is always a bug, never exemptable: use the tx parameter the closure was given instead of the "+
		"receiver's own storage field. Escapes:\n  %s", len(lines), strings.Join(lines, "\n  "))
}

var atomicityAuditRe = regexp.MustCompile(`^(writeAuditEvent|writeAuditEventFull|Log[A-Z])`)
var atomicityDenialRe = regexp.MustCompile(`Denied$`)

// atomicityFailureAuditRe names the writers that store an event with
// Success=false: writeAuditEventFailed and writeAuditEventFailedFull (#3363).
// atomicityAuditRe matches both by its writeAuditEvent prefix, so without this
// a failure event was scanned as a SUCCESS claim (R1.17, AUDIT-DISCLOSURE-NOV-1)
// and needed an AUDIT: row it should never have needed.
var atomicityFailureAuditRe = regexp.MustCompile(`^writeAuditEventFailed`)

// isAtomicitySuccessAudit reports whether a c.<name>(...) call writes a SUCCESS
// audit event: an audit writer that is neither a failure writer nor a *Denied one.
func isAtomicitySuccessAudit(name string) bool {
	return atomicityAuditRe.MatchString(name) &&
		!atomicityFailureAuditRe.MatchString(name) && !atomicityDenialRe.MatchString(name)
}

// auditBeforeWriteHit is one function where an audit call textually precedes
// a later c.storage.<write> call in the same source.
type auditBeforeWriteHit struct {
	file, fn  string
	auditLine int
	auditCall string
	writeLine int
	writeCall string
	// viaHelper: the write the audit precedes is a call into a package-local helper
	// (atomicity_helpers_test.go); the scan before the widening did not see it.
	viaHelper bool
	widened   bool
}

// scanAuditBeforeWriteHits mirrors scratch/txscan2/before.go's
// auditBeforeWrite: for every internal/core function, find an audit call
// (c.writeAuditEvent*/c.Log<X>, EXCLUDING c.writeAuditEventFailed,
// c.writeAuditEventFailedFull and any c.Log<X>Denied call — all are
// denial/failure events (isAtomicitySuccessAudit), exempt by
// construction since their entire point is reporting that something did NOT
// happen) whose source position is earlier than the LAST c.storage.<write>
// call in the same function body. This is control-flow-blind, same caveat as
// scanAtomicityHits: an audit on one branch and a write on a different,
// mutually exclusive branch is flagged exactly like a true sequential case.
func scanAuditBeforeWriteHits(t *testing.T, files []string) []auditBeforeWriteHit {
	t.Helper()
	var hits []auditBeforeWriteHit
	fset := token.NewFileSet()
	helpers := loadAtomicityHelpers(t, files)
	recvs := atomicityReceivers(t, files)
	for _, p := range files {
		name := srcpath.CoreFamilyRel(p)
		if strings.Contains(filepath.Base(p), "generated") {
			continue
		}
		f, perr := parser.ParseFile(fset, p, nil, 0)
		if perr != nil {
			t.Fatalf("atomicity guard: cannot parse %s: %v", p, perr)
		}
		dir := filepath.Dir(p)
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			if fd.Recv == nil { // a free function of a widened root (atomicity_free_functions_test.go)
				if h := freeFunctionHandle(p, fd); h != "" {
					if hit, found := freeFunctionAuditBeforeWrite(fset, fd, h, dir, name, atomicityFnKey(p, "", fd.Name.Name), helpers); found {
						hits = append(hits, hit)
					}
				}
				continue
			}
			recvType, ident, field, ok := atomicityRecvOf(fd, recvs[dir])
			if !ok {
				continue
			}
			fnName := atomicityFnKey(p, recvType, fd.Name.Name)
			wide := atomicityWidened(recvType, ident)

			type auditCall struct {
				pos  token.Pos
				name string
			}
			var audits []auditCall
			var lastWrite, lastHelper token.Pos
			var lastWriteName, lastHelperName string
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if h := helperWriteCall(call, dir, helpers, ident, field); h != "" && call.Pos() > lastHelper {
					lastHelper, lastHelperName = call.Pos(), "helper "+h
				}
				s, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if id, ok := s.X.(*ast.Ident); ok && id.Name == ident && isAtomicitySuccessAudit(s.Sel.Name) {
					audits = append(audits, auditCall{pos: call.Pos(), name: s.Sel.Name})
				}
				if inner, ok := s.X.(*ast.SelectorExpr); ok && inner.Sel.Name == field && atomicityWriteVerbRe.MatchString(s.Sel.Name) {
					if call.Pos() > lastWrite {
						lastWrite, lastWriteName = call.Pos(), s.Sel.Name
					}
				}
				return true
			})
			if lastWrite == 0 && lastHelper == 0 {
				continue
			}
			// A direct write decides first, as before the helper widening; a hit that
			// only a helper-wrapped write produces is marked viaHelper.
			for _, a := range audits {
				if a.pos < lastWrite {
					hits = append(hits, auditBeforeWriteHit{
						file: name, fn: fnName, widened: wide,
						auditLine: fset.Position(a.pos).Line, auditCall: a.name,
						writeLine: fset.Position(lastWrite).Line, writeCall: lastWriteName,
					})
					break // one report per function, matching scratch/txscan2/before.go
				}
				if a.pos < lastHelper {
					hits = append(hits, auditBeforeWriteHit{
						file: name, fn: fnName, viaHelper: true, widened: wide,
						auditLine: fset.Position(a.pos).Line, auditCall: a.name,
						writeLine: fset.Position(lastHelper).Line, writeCall: lastHelperName,
					})
					break
				}
			}
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].fn < hits[j].fn })
	return hits
}

// loadAuditExemptions reads docs/atomicity-exempt.tsv the same way
// loadAtomicityExemptions does, but only rows whose function field starts
// with the "AUDIT:" prefix -- kept distinct from the write-count exemptions
// above because the SAME function can legitimately need an entry for both
// checks, for different reasons.
func loadAuditExemptions(t *testing.T, path string) map[string]bool {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("atomicity guard: cannot read %s: %v", path, err)
	}
	out := map[string]bool{}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 3 {
			t.Fatalf("atomicity guard: %s:%d: expected 3 tab-separated fields (function, class, reason), got %d: %q", path, i+1, len(fields), line)
		}
		if after, ok := strings.CutPrefix(fields[0], "AUDIT:"); ok {
			out[after] = true
		}
	}
	return out
}

// TestAtomicityGuard_AuditBeforeWrite is Session O follow-up's
// AUDIT-BEFORE-WRITE check (scratch/txscan2): a SUCCESS audit event written
// before a later storage call in the same function claims an outcome before
// it's known -- if that later write then fails, the audit trail already
// asserted something that didn't (fully) happen. Denial/failure events are
// exempt by construction (loadAuditExemptions only loads "AUDIT:"-prefixed
// TSV rows); every other hit needs a reviewed "AUDIT:<fn>" entry explaining
// why it's safe (e.g. a false positive from a mutually exclusive branch, or
// an event describing a fact that's already true regardless of the later
// write's outcome), or the event should move after the write/commit.
func TestAtomicityGuard_AuditBeforeWrite(t *testing.T) {
	g := guardrules.Rollout(t)
	hits := scanAuditBeforeWriteHits(t, atomicitySources(t))
	exempt := loadAuditExemptions(t, "../../../docs/atomicity-exempt.tsv")

	var unclassified, viaHelper, widened []string
	for _, h := range hits {
		if exempt[h.fn] {
			continue
		}
		if h.widened {
			widened = append(widened, fmt.Sprintf("%s (%s): audit call %s@%d precedes %s@%d",
				h.fn, h.file, h.auditCall, h.auditLine, h.writeCall, h.writeLine))
		} else if h.viaHelper {
			viaHelper = append(viaHelper, fmt.Sprintf("%s (%s): audit call %s@%d precedes %s@%d",
				h.fn, h.file, h.auditCall, h.auditLine, h.writeCall, h.writeLine))
		} else {
			unclassified = append(unclassified, fmt.Sprintf("%s (%s): audit call %s@%d precedes storage.%s@%d",
				h.fn, h.file, h.auditCall, h.auditLine, h.writeCall, h.writeLine))
		}
	}
	if len(unclassified) > 0 {
		t.Fatalf("atomicity guard: %d function(s) have a SUCCESS audit event that precedes a later storage "+
			"write in the same function, with no reviewed \"AUDIT:<fn>\" entry in docs/atomicity-exempt.tsv. "+
			"Either move the audit call after the write/commit, or add a reviewed AUDIT:<fn> line explaining "+
			"why it's safe. Unclassified:\n  %s", len(unclassified), strings.Join(unclassified, "\n  "))
	}
	if len(widened) > 0 {
		g.Errorf("atomicity guard: %d function(s) on a receiver or in a package the guard started walking in #5334 "+
			"have a SUCCESS audit event that precedes a later storage write, with no reviewed \"AUDIT:<fn>\" entry "+
			"in docs/atomicity-exempt.tsv. Move the audit call after the write/commit, or add a reviewed "+
			"AUDIT:<fn> line. Unclassified:\n  %s", len(widened), strings.Join(widened, "\n  "))
	}
	if len(viaHelper) > 0 {
		g.Errorf("atomicity guard: %d function(s) have a SUCCESS audit event that precedes a later write made "+
			"through a package-local helper (helper <name>, see atomicity_helpers_test.go), with no reviewed "+
			"\"AUDIT:<fn>\" entry in docs/atomicity-exempt.tsv. Move the audit call after the write/commit, or "+
			"add a reviewed AUDIT:<fn> line explaining why it's safe. Unclassified:\n  %s",
			len(viaHelper), strings.Join(viaHelper, "\n  "))
	}
}
