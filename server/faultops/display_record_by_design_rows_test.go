package faultops

// display_record_by_design_rows_test.go: the preconditions the #4963 display-record
// rows (oracle_a_by_design_entry_display_record_invitation_test.go, KFZ-2026-209) rest
// on, checked rather than asserted in their comments.

import (
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// displayRecordRows returns the registered rows of that file, by their judgedUnderIOFaults
// flag and display-record ordinal; the test fails if they are gone, so a rename cannot
// leave this check vacuous.
func displayRecordRows(t *testing.T) []oracleAByDesignError {
	t.Helper()
	var out []oracleAByDesignError
	for _, e := range oracleAByDesignErrors {
		if e.method == "LogAuditEvent" && e.nth == displayRecordNth && strings.HasPrefix(e.designComment, displayRecordDesign[:40]) {
			out = append(out, e)
		}
	}
	if len(out) != 4 {
		t.Fatalf("want the 4 display-record rows (project and global invitation x error and panic), found %d", len(out))
	}
	return out
}

// TestDisplayRecordRows_FaultedCallIsTheDisplayRecord: the row's (method, nth) is the
// credential.displayed_out_of_band write, not another audit call of the op. A KindError
// on it must come back as the withheld-credential answer (503 with
// CredentialDisplayUnrecordedMessage) and carry no setup link.
func TestDisplayRecordRows_FaultedCallIsTheDisplayRecord(t *testing.T) {
	for _, e := range displayRecordRows(t) {
		if e.kind != faultstorage.KindError {
			continue // the panic row names the same call; its own case is driven by TestOracleAByDesign_RowsAreLoadBearing
		}
		t.Run(e.op, func(t *testing.T) {
			in, outcome, reason := driveFaultCase(t, e.op, e.method, e.nth, faultstorage.KindError)
			if outcome != driveObserved {
				t.Fatalf("case not driven: %s: %s", outcome, reason)
			}
			if in.result.Success || !strings.HasPrefix(in.result.Detail, "HTTP 503:") {
				t.Fatalf("want a 503, got %q", in.result.Detail)
			}
			// the JSON body escapes nothing in the message's first sentence
			first, _, _ := strings.Cut(core.CredentialDisplayUnrecordedMessage, ";")
			if !strings.Contains(in.result.Detail, first) {
				t.Fatalf("the faulted call is not the display record: response %q lacks %q", in.result.Detail, first)
			}
			if strings.Contains(in.result.Detail, "/auth/setup/") {
				t.Fatalf("a setup link was handed out: %q", in.result.Detail)
			}
			// the ordinal before it (setup_link.delivered, best-effort) does not withhold the link
			prev, outcome, reason := driveFaultCase(t, e.op, e.method, e.nth-1, faultstorage.KindError)
			if outcome != driveObserved {
				t.Fatalf("previous ordinal not driven: %s: %s", outcome, reason)
			}
			if !prev.result.Success {
				t.Fatalf("LogAuditEvent#%d is expected to be the best-effort setup_link.delivered write, but faulting it failed the op: %q", e.nth-1, prev.result.Detail)
			}
		})
	}
}

// TestDisplayRecordRows_KeepIOFaultJudging: the rows do not turn their ops into
// credential flows, so FuzzIOFaultOperations still applies every state oracle to every
// other IO fault of the two invitation routes. Without judgedUnderIOFaults a by-design
// row anywhere on the op would switch those oracles off for the whole op and make the
// reproducer 44410943c528696c pass vacuously. The login op stays a credential flow.
func TestDisplayRecordRows_KeepIOFaultJudging(t *testing.T) {
	for _, e := range displayRecordRows(t) {
		if !e.judgedUnderIOFaults {
			t.Errorf("%s: display-record row without judgedUnderIOFaults", e.op)
		}
		if isCredentialFlowOp(e.op) {
			t.Errorf("%s: treated as a credential flow; FuzzIOFaultOperations would judge none of its IO faults", e.op)
		}
	}
	if !isCredentialFlowOp("REST POST /auth/login") {
		t.Error("REST POST /auth/login is no longer a credential flow: the judgedUnderIOFaults filter is too wide")
	}
}
