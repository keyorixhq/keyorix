// cancel_after_effect_test.go — FAULTOPS-CANCEL-1: the "client gone after the
// commit" fault for oracle (f).
//
// Every other fault kind leaves the request context alive, so the class "the
// write committed, its acknowledgement was lost, and the client went away" was
// guarded only by internal/core/session_write_landed_client_gone_test.go
// (#6323). cancel-after-effect closes that gap: the faulted storage call really
// runs (its effect lands), the server-side context of the REST request in
// flight is cancelled at once (faultstorage.OnEffect, before the caller sees
// anything), and the call reports the injected error. The response is still
// read by the harness, but no client is left to use a session in it: whatever
// the server answers, it must not leave a live session behind on a failure.
//
// What it requires (checkCancelAfterEffect), the outcome the core tests pin:
//   - oracle (f): a failure leaves no new Session row (the landed row was
//     written and delivered, or compensated, never left live);
//   - no new auth.undelivered_session_unresolved row: with no other fault
//     armed, the read-back and the compensation run on undoContext and must
//     resolve (the #6323 regression, a read-back on the cancelled request
//     context, leaves exactly this row and the live session);
//   - a session the op deleted as undelivered (auth.undelivered_session_revoked)
//     is never reported as a successful sign-in.
//
// What it does not cover: gRPC ops (no session-issuing op is gRPC), and a
// cancellation that lands between two storage calls rather than inside the
// acknowledgement of one.
package faultops

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"gorm.io/gorm"
)

// requestCanceller hands a fault the cancel function of the REST request in
// flight on one world. Every world's router is wrapped by it; the wrap only
// adds a cancel to the context net/http already cancels when ServeHTTP returns,
// so a world nobody cancels from behaves exactly as before.
type requestCanceller struct {
	mu     sync.Mutex
	cancel context.CancelFunc
}

// cancellableRoutes keeps the wrapped router's chi.Routes view, which
// utcGuardGETRoutes walks through httpServer.Config.Handler.
// chiRoutes is chi.Routes under another name: embedding chi.Routes itself would
// name the field Routes, which shadows the promoted Routes method.
type chiRoutes = chi.Routes

type cancellableRoutes struct {
	chiRoutes
	serve http.Handler
}

func (c cancellableRoutes) ServeHTTP(w http.ResponseWriter, r *http.Request) { c.serve.ServeHTTP(w, r) }

func (rc *requestCanceller) wrap(next http.Handler) http.Handler {
	h := rc.wrapServe(next)
	if routes, ok := next.(chi.Routes); ok {
		return cancellableRoutes{chiRoutes: routes, serve: h}
	}
	return h
}

func (rc *requestCanceller) wrapServe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		rc.mu.Lock()
		rc.cancel = cancel
		rc.mu.Unlock()
		defer func() {
			rc.mu.Lock()
			rc.cancel = nil
			rc.mu.Unlock()
		}()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// cancelInFlight cancels the request in flight and reports whether there was one.
func (rc *requestCanceller) cancelInFlight() bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.cancel == nil {
		return false
	}
	rc.cancel()
	return true
}

// worldMemDSNs maps a SQLite world's *gorm.DB to its in-memory DSN, so
// keepWorldDBAlive can open a second connection to the same database.
var worldMemDSNs sync.Map // *gorm.DB -> string

func rememberWorldMemDSN(tb tbLite, db *gorm.DB, dsn string) {
	worldMemDSNs.Store(db, dsn)
	tb.Cleanup(func() { worldMemDSNs.Delete(db) })
}

// keepWorldDBAlive holds one idle extra connection to a SQLite world's
// in-memory database for the world's lifetime. Cancelling a request whose
// transaction is still open makes database/sql roll it back and DISCARD the
// connection (Tx.awaitDone); with the world's single pooled connection that
// discards the whole in-memory database, which a file database or Postgres
// would survive. The keeper makes the harness behave like those: the pool
// reconnects to the same data. No-op on Postgres.
func keepWorldDBAlive(t *testing.T, w *faultWorld) {
	t.Helper()
	dsn, ok := worldMemDSNs.Load(w.db)
	if !ok {
		return
	}
	if _, kept := keptWorldDBs.LoadOrStore(w.db, true); kept {
		return
	}
	keeper, err := sql.Open("sqlite3", dsn.(string))
	if err != nil {
		t.Fatalf("keepWorldDBAlive: %v", err)
	}
	keeper.SetMaxOpenConns(1)
	if err := keeper.Ping(); err != nil {
		t.Fatalf("keepWorldDBAlive: %v", err)
	}
	t.Cleanup(func() {
		_ = keeper.Close()
		keptWorldDBs.Delete(w.db)
	})
}

var keptWorldDBs sync.Map // *gorm.DB -> true

// cancelAfterEffectKind is the name the sweep and the guard report the fault
// under. Underneath it is faultstorage.KindEffectThenError plus the OnEffect
// cancel, so decodeFuzzOp's corpus encoding is unchanged.
const cancelAfterEffectKind = "cancel-after-effect"

// driveCancelAfterEffect runs opCatalog[opIdx] on the reused pair with method
// mi's nth call faulted as cancel-after-effect. seen is nil when the fault never
// fired (or the harness skipped); cancelled reports whether a REST request was
// in flight to cancel; sink holds the standard oracles' findings for the case
// (a-e run unchanged on it). plant, when non-nil, runs right after the cancel
// (red proofs only).
func driveCancelAfterEffect(t *testing.T, opIdx, mi, nth int, ref, w *faultWorld, plant func(*faultWorld)) (seen *oracleInput, cancelled bool, sink *driveSink) {
	t.Helper()
	keepWorldDBAlive(t, w)
	// resetForReuse replaces w.faulty on every iteration and re-registers
	// w.onEffect on the new wrapper, so the hook is set on the world.
	w.onEffect = func() {
		cancelled = w.requests.cancelInFlight()
		if plant != nil {
			plant(w)
		}
	}
	w.faulty.OnEffect(w.onEffect)
	w.nthOverride = nth
	defer func() {
		w.onEffect = nil
		w.faulty.OnEffect(nil)
		w.nthOverride = 0
	}()
	data := encodeLegacyFuzzOp(opIdx, mi, 1, fuzzKindSelector(faultstorage.KindEffectThenError))
	sink = &driveSink{t: t}
	func() {
		defer func() { rethrowUnlessDriveAbort(recover()) }()
		runOneFuzzIterationReporting(t, sink, data, ref, w, func(in oracleInput) { seen = &in })
	}()
	return seen, cancelled, sink
}

// checkCancelAfterEffect is the oracle for one cancel-after-effect case (see the
// file comment).
func checkCancelAfterEffect(t fuzzVerdict, label string, in oracleInput) {
	t.Helper()
	checkNoUndeliveredSession(t, label+" ("+cancelAfterEffectKind+")", in)
	if n := addedAuditEvents(in.before, in.after, core.EventUndeliveredSessionUnresolved); n > 0 {
		t.Errorf("%s: CANCEL-AFTER-EFFECT VIOLATION — %s#%d's effect landed and the client went away, and %d %s row(s) "+
			"were written: whether the session exists could not be settled, although nothing but the cancelled request "+
			"context was faulted. The read-back and the compensation must run on undoContext "+
			"(internal/core/session_undelivered.go, #6323)", label, in.method, in.nth, n, core.EventUndeliveredSessionUnresolved)
	}
	if in.result.Success && addedAuditEvents(in.before, in.after, core.EventUndeliveredSessionRevoked) > 0 {
		t.Errorf("%s: CANCEL-AFTER-EFFECT VIOLATION — reported SUCCESS (%s) although it deleted its session as "+
			"undelivered (%s): the response names a session that no longer exists", label, in.result.Detail,
			core.EventUndeliveredSessionRevoked)
	}
}

// addedAuditEvents counts AuditEvent rows of eventType present in after and not
// in before (multiset over canonical rows, like addedRows).
func addedAuditEvents(before, after dbSnapshot, eventType string) int {
	only := func(s dbSnapshot) dbSnapshot {
		var rows []string
		for _, r := range s.Tables["AuditEvent"].Rows {
			if auditRowIs(r, eventType) {
				rows = append(rows, r)
			}
		}
		return dbSnapshot{Tables: map[string]tableSnapshot{"AuditEvent": {Table: "AuditEvent", Rows: rows}}}
	}
	return addedRows(only(before), only(after), "AuditEvent")
}

func auditRowIs(row, eventType string) bool {
	return snapshotHasAuditEvent(dbSnapshot{Tables: map[string]tableSnapshot{"AuditEvent": {Rows: []string{row}}}}, eventType)
}

// sessionCommitMethods are the storage calls whose effect can be a committed
// session: the transaction that wraps an audited session insert, a bare
// CreateSession, and the refresh's RotateSession. The sweep faults every call to
// them as cancel-after-effect; other methods keep the sweep's first-three cap.
var sessionCommitMethods = map[string]bool{"WithTransaction": true, "CreateSession": true, "RotateSession": true}

func cancelAfterEffectLimit(method string, calls int) int {
	if sessionCommitMethods[method] {
		return calls
	}
	return min(calls, 3)
}

// cancelCaseResult is one cancel-after-effect case's outcome.
type cancelCaseResult struct {
	ran         bool // the fault fired and a request was in flight to cancel
	compensated bool // the op deleted a landed session as undelivered
	violated    bool // checkCancelAfterEffect reported (as t.Error)
}

// runCancelAfterEffectCase drives one case and reports checkCancelAfterEffect's
// findings on t.
func runCancelAfterEffectCase(t *testing.T, key string, opIdx, mi, nth int, ref, w *faultWorld) cancelCaseResult {
	t.Helper()
	seen, didCancel, _ := driveCancelAfterEffect(t, opIdx, mi, nth, ref, w, nil)
	if seen == nil || !didCancel {
		return cancelCaseResult{}
	}
	res := cancelCaseResult{ran: true, compensated: addedAuditEvents(seen.before, seen.after, core.EventUndeliveredSessionRevoked) > 0}
	oracle := &driveSink{t: t}
	checkCancelAfterEffect(oracle, key, *seen)
	for _, f := range oracle.findings {
		t.Error(f)
	}
	res.violated = len(oracle.findings) > 0
	return res
}

// profileOpCalls runs opCatalog[opIdx] fault-free on w and counts its storage
// calls per method; it fails t unless the run succeeded and wrote a session.
func profileOpCalls(t *testing.T, w *faultWorld, opIdx int) map[string]int {
	t.Helper()
	ctx := context.Background()
	op := opCatalog[opIdx]
	w.resetForReuse(t, nil)
	var state any
	if op.Setup != nil {
		var err error
		if state, err = op.Setup(ctx, w); err != nil {
			t.Fatalf("%s: setup: %v", op.Key, err)
		}
	}
	drainAllBackgroundGoroutines()
	before, err := snapshotDB(w.db)
	if err != nil {
		t.Fatal(err)
	}
	start := len(w.faulty.Calls())
	w.faulty.Arm(nil)
	if res, err := op.Execute(ctx, w, state); err != nil || !res.Success {
		t.Fatalf("%s: fault-free run did not succeed (%v, %q)", op.Key, err, res.Detail)
	}
	drainAllBackgroundGoroutines()
	after, err := snapshotDB(w.db)
	if err != nil {
		t.Fatal(err)
	}
	if addedRows(before, after, "Session") == 0 {
		t.Fatalf("%s: the fault-free run wrote no session", op.Key)
	}
	counts := map[string]int{}
	for _, c := range w.faulty.Calls()[start:] {
		counts[c.Method]++
	}
	return counts
}

// sessionCommitCases lists (method index, nth) for every call to a
// sessionCommitMethods method the op makes fault-free, in a stable order.
func sessionCommitCases(t *testing.T, w *faultWorld, opIdx int) [][2]int {
	t.Helper()
	counts := profileOpCalls(t, w, opIdx)
	var cases [][2]int
	for mi, m := range storageInterfaceMethodNames() {
		if !sessionCommitMethods[m] {
			continue
		}
		for nth := 1; nth <= counts[m]; nth++ {
			cases = append(cases, [2]int{mi, nth})
		}
	}
	return cases
}

func opIndex(t *testing.T, key string) int {
	t.Helper()
	for i, e := range opCatalog {
		if e.Key == key {
			return i
		}
	}
	t.Fatalf("session-issuing op %q is not in opCatalog: update sessionIssuingOps", key)
	return -1
}

// TestCancelAfterEffect_SessionCommitsLeaveNoSession faults every session
// commit of every session-issuing op as cancel-after-effect. It is the subset of
// TestUndeliveredSessionSweep's cancel cases that decides the class, cheap
// enough to run on Postgres as well (the sweep skips there). Calibration: on
// every op at least one case must land a session and compensate it, or the case
// list no longer reaches the session write.
func TestCancelAfterEffect_SessionCommitsLeaveNoSession(t *testing.T) {
	ref, w := buildReusableFaultWorld(t, nil), buildReusableFaultWorld(t, nil)
	for _, key := range sessionIssuingOps {
		t.Run(key, func(t *testing.T) {
			opIdx := opIndex(t, key)
			ran, compensated := 0, 0
			for _, c := range sessionCommitCases(t, w, opIdx) {
				res := runCancelAfterEffectCase(t, key, opIdx, c[0], c[1], ref, w)
				if res.ran {
					ran++
				}
				if res.compensated {
					compensated++
				}
			}
			if compensated == 0 {
				t.Fatalf("%s: none of %d %s cases landed a session and compensated it; the class was not exercised", key, ran, cancelAfterEffectKind)
			}
			t.Logf("%s: %d cases, %d compensated an undelivered session", key, ran, compensated)
		})
	}
}

// plantReadBackOnRequestContext re-creates the #6323 regression without
// touching production code: right after the cancel, the next GetSession (the
// read-back) fails with context.Canceled, which is what a read-back on the
// cancelled request context returned before #6323 moved it to undoContext.
// Arm clears the fired latch; the planted GetSession fault sets it again when
// the read-back runs, so the harness still evaluates the case.
func plantReadBackOnRequestContext(w *faultWorld) {
	w.faulty.Arm(&faultstorage.FaultSpec{Method: "GetSession", NthCall: 1, Kind: faultstorage.KindError, Err: context.Canceled})
}

// TestCancelAfterEffect_RedOnPlantedReadBackRegression proves the oracle sees
// the class it exists for, on every session-issuing op: each case that
// compensates a landed session when correct is reported once the planted
// regression is in place.
func TestCancelAfterEffect_RedOnPlantedReadBackRegression(t *testing.T) {
	ref, w := buildReusableFaultWorld(t, nil), buildReusableFaultWorld(t, nil)
	for _, key := range sessionIssuingOps {
		t.Run(key, func(t *testing.T) {
			opIdx := opIndex(t, key)
			red := 0
			for _, c := range sessionCommitCases(t, w, opIdx) {
				clean, didCancel, _ := driveCancelAfterEffect(t, opIdx, c[0], c[1], ref, w, nil)
				if clean == nil || !didCancel || addedAuditEvents(clean.before, clean.after, core.EventUndeliveredSessionRevoked) == 0 {
					continue // not a case that lands a session
				}
				label := fmt.Sprintf("%s %s#%d", key, storageInterfaceMethodNames()[c[0]], c[1])
				planted, didCancel, _ := driveCancelAfterEffect(t, opIdx, c[0], c[1], ref, w, plantReadBackOnRequestContext)
				if planted == nil || !didCancel {
					t.Fatalf("%s: the planted case did not run (fired=%t, cancelled=%t)", label, planted != nil, didCancel)
				}
				sink := &driveSink{t: t}
				checkCancelAfterEffect(sink, label, *planted)
				if len(sink.findings) == 0 {
					t.Errorf("RED PROOF FAILED: %s: the planted read-back on the cancelled request context was not reported", label)
					continue
				}
				red++
				t.Logf("planted regression reported: %s", sink.findings[0])
			}
			if red == 0 {
				t.Fatalf("%s: no case landed a session to plant the regression on", key)
			}
		})
	}
}
