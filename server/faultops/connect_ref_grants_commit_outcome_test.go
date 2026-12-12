package faultops

// CORE-ERRORS-TAILS-1 item 3 (#5335): the ref-grant routes under an unknown commit
// outcome, the COMMIT-OUTCOME-503-1 check (commit_outcome_503_test.go) over the four
// ref-grant ops. At the COMMIT of the mutation transaction (the ordinal that fires on
// the op's own audit row, LogAuditEvent#1: these routes have no re-auth row):
//   - the answer is the retryable 503 / Unavailable "storage unavailable" one, never a
//     400 or 500 that reads as a refusal (a retry would then find the change landed);
//   - the state matches the answer's ambiguity: the audit row exists exactly when the
//     commit landed, and the grant set changed exactly when it landed.

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestCommitOutcome_RefGrantRoutesAnswerUnavailable(t *testing.T) {
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatal(err)
	}
	// The deletes are the widening direction (the connector's last grant): a delete that
	// leaves another grant is an owed revocation, which re-commits without its row after a
	// failed commit and answers 200 by design (the owed-audit sweep judges it).
	cases := []struct {
		name   string
		op     operation
		answer string // prefix of opResult.Detail
		event  string // the audit row that commits with the change
		delta  int64  // change of the grant count when the commit lands
	}{
		{"REST create", commitOutcomeOp(t, restCreateRefGrantKey), commitOutcome503Prefix, "connect.ref_grant_create", +1},
		{"gRPC create", commitOutcomeOp(t, grpcCreateRefGrantKey), "Unavailable", "connect.ref_grant_create", +1},
		{"REST delete of the last grant", refGrantLastDeleteOp(restDeleteRefGrantKey, restDeleteRefGrantExec), commitOutcome503Prefix, "connect.ref_grant_delete", -1},
		{"gRPC delete of the last grant", refGrantLastDeleteOp(grpcDeleteRefGrantKey, grpcDeleteRefGrantExec), "Unavailable", "connect.ref_grant_delete", -1},
	}
	w := buildReusableFaultWorld(t, nil)
	pool := installIOFaultPool(t, w)
	ctx := context.Background()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			op := tc.op
			for _, kind := range []ioFaultKind{ioCommitAckLost, ioCommitNeverArrived} {
				judged := 0
				for at := 1; ; at++ {
					if at > 64 {
						t.Fatalf("%s: the op still reached statement 64", kind)
					}
					w.resetForReuse(t, nil)
					state, err := op.Setup(ctx, w)
					if err != nil {
						t.Fatalf("setup: %v", err)
					}
					drainAllBackgroundGoroutines()
					var before int64
					if err := w.db.Model(&models.ConnectRefGrant{}).Count(&before).Error; err != nil {
						t.Fatal(err)
					}
					pool.Arm(&ioFault{kind: kind, at: at})
					ex := execIOGuarded(ctx, w, op, state)
					fired, attr := pool.Fired()
					pool.Disarm()
					if ex.timedOut || ex.panicked != nil || ex.err != nil {
						t.Fatalf("%s@%d: timedOut=%v panicked=%v err=%v", kind, at, ex.timedOut, ex.panicked, ex.err)
					}
					if !fired {
						break
					}
					drainAllBackgroundGoroutines()
					if attr.method != "LogAuditEvent" || attr.nth != 1 {
						continue
					}
					judged++
					var rows, after int64
					if err := w.db.Raw("SELECT count(*) FROM audit_events WHERE event_type = ?", tc.event).Scan(&rows).Error; err != nil {
						t.Fatal(err)
					}
					if err := w.db.Model(&models.ConnectRefGrant{}).Count(&after).Error; err != nil {
						t.Fatal(err)
					}
					label := fmt.Sprintf("%s@%d", kind, at)
					if !strings.HasPrefix(ex.res.Detail, tc.answer) {
						t.Errorf("%s: want a retryable %q answer, got %q", label, tc.answer, ex.res.Detail)
					}
					landed := kind == ioCommitAckLost
					if (rows > 0) != landed {
						t.Errorf("%s: %d %s row(s), want the change landed=%v", label, rows, tc.event, landed)
					}
					if want := before + map[bool]int64{true: tc.delta, false: 0}[landed]; after != want {
						t.Errorf("%s: %d grant(s) after the call, want %d (landed=%v)", label, after, want, landed)
					}
				}
				if judged == 0 {
					t.Errorf("%s: the sweep never faulted the mutation's own audit row (LogAuditEvent#1): the check is vacuous", kind)
				}
			}
		})
	}
}
