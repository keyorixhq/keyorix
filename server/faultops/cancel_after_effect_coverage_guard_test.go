package faultops

// cancel_after_effect_coverage_guard_test.go — FAULTOPS-CANCEL-1 item 3. The
// cancel-after-effect kind (cancel_after_effect_test.go) and oracle (f) run
// only on the ops listed in sessionIssuingOps, a hand-kept list. An op that
// starts writing a session (a new sign-in route, a registered op) without
// being added would never meet the client-gone class. This guard derives the
// set instead of trusting the list: it runs every opCatalog op once, fault
// free, and any op whose run calls CreateSession or RotateSession, or adds a
// sessions row with a new ID, must be in sessionIssuingOps. (An op that only
// updates a session, such as a step-up stamping the presenting session, is not
// a writer: its row is not new.)
//
// Report-only first (docs/guard-rollout.d/TestEverySessionIssuingOpIsCancelSwept.tsv):
// findings are logged on pull requests and block on main and nightly.
//
// What it does not cover: a session written only on a branch the op's
// fault-free run does not take (the fault-free run is the op's defined
// success path), and session writers outside opCatalog (the passwordless
// WebAuthn finish, INV-CORE-session-delivered-or-absent's "Not covered").

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// sessionWriteMethods are the storage methods that write a session row.
var sessionWriteMethods = []string{"CreateSession", "RotateSession"}

// newSessionIDs counts the sessions rows in after whose ID is not in before.
func newSessionIDs(t *testing.T, before, after dbSnapshot) int {
	t.Helper()
	ids := func(s dbSnapshot) map[float64]bool {
		m := map[float64]bool{}
		for _, r := range s.Tables["Session"].Rows {
			var row struct{ ID *float64 }
			if err := json.Unmarshal([]byte(r), &row); err != nil || row.ID == nil {
				t.Fatalf("a sessions snapshot row has no ID (%v): %s", err, r)
			}
			m[*row.ID] = true
		}
		return m
	}
	had, n := ids(before), 0
	for id := range ids(after) {
		if !had[id] {
			n++
		}
	}
	return n
}

func TestEverySessionIssuingOpIsCancelSwept(t *testing.T) {
	if testing.Short() {
		t.Skip("runs every opCatalog op; run without -short (repo-guards runs it)")
	}
	if os.Getenv("KEYORIX_TEST_PG_DSN") != "" {
		t.Skip("repo-guards runs this on SQLite; TestEverySessionIssuingOpIsCancelSwept_Postgres runs the same body on Postgres")
	}
	checkEverySessionIssuingOpIsCancelSwept(t, guardrules.Rollout(t))
}

// checkEverySessionIssuingOpIsCancelSwept is the body of
// TestEverySessionIssuingOpIsCancelSwept; g is the caller's guardrules.Rollout
// reporter. It runs on whichever backend the worlds use (SQLite, or Postgres
// when KEYORIX_TEST_PG_DSN is set).
func checkEverySessionIssuingOpIsCancelSwept(t *testing.T, g testing.TB) {
	t.Helper()
	ctx := context.Background()
	w := buildReusableFaultWorld(t, nil)
	writers, skipped := 0, 0
	for _, op := range opCatalog {
		w.resetForReuse(t, nil)
		var state any
		if op.Setup != nil {
			var err error
			if state, err = op.Setup(ctx, w); err != nil {
				// Not this guard's finding: the op's own sweep fails on it.
				t.Logf("%s: setup failed (%v); not profiled", op.Key, err)
				skipped++
				continue
			}
		}
		drainAllBackgroundGoroutines()
		before, err := snapshotDB(w.db)
		if err != nil {
			t.Fatal(err)
		}
		start := len(w.faulty.Calls())
		w.faulty.Arm(nil)
		_, _ = op.Execute(ctx, w, state)
		drainAllBackgroundGoroutines()
		after, err := snapshotDB(w.db)
		if err != nil {
			t.Fatal(err)
		}
		var called []string
		for _, c := range w.faulty.Calls()[start:] {
			if slices.Contains(sessionWriteMethods, c.Method) && !slices.Contains(called, c.Method) {
				called = append(called, c.Method)
			}
		}
		added := newSessionIDs(t, before, after)
		if len(called) == 0 && added == 0 {
			continue
		}
		writers++
		if !slices.Contains(sessionIssuingOps, op.Key) {
			g.Errorf("%s writes a session (calls %v, %d sessions row(s) added) but is not in sessionIssuingOps: "+
				"oracle (f) and the cancel-after-effect kind never run on it; add it to sessionIssuingOps "+
				"(undelivered_session_oracle_test.go) so TestUndeliveredSessionSweep and "+
				"TestCancelAfterEffect_SessionCommitsLeaveNoSession cover it", op.Key, called, added)
		}
	}
	for _, key := range sessionIssuingOps {
		if !slices.ContainsFunc(opCatalog, func(op operation) bool { return op.Key == key }) {
			g.Errorf("sessionIssuingOps lists %q, which is not in opCatalog", key)
		}
	}
	if writers < len(sessionIssuingOps) {
		g.Errorf("calibration: only %d opCatalog op(s) were seen writing a session, fewer than the %d in sessionIssuingOps; the profiling missed some", writers, len(sessionIssuingOps))
	}
	t.Logf("%d ops profiled, %d write a session, %d not profiled (setup failed)", len(opCatalog)-skipped, writers, skipped)
}

// TestEverySessionIssuingOpIsCancelSwept_Postgres runs the guard's profiling
// against Postgres worlds: an op that writes a session only there (a dialect
// branch, a row the SQLite snapshot cannot see) would otherwise never meet the
// client-gone class on the backend the pilot runs.
func TestEverySessionIssuingOpIsCancelSwept_Postgres(t *testing.T) {
	if testing.Short() {
		t.Skip("runs every opCatalog op; run without -short")
	}
	if os.Getenv(pgDSNEnv) == "" {
		t.Skipf("%s needs PostgreSQL: environment variable %s is not set", t.Name(), pgDSNEnv)
	}
	checkEverySessionIssuingOpIsCancelSwept(t, guardrules.Rollout(t))
}
