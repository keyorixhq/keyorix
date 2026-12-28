package faultops

import (
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

const sodPolicyCreateOp = "REST POST /api/v1/sod/policies"

// TestSoDPolicyCreate_ScanFault_IsRecordedNotFailed drives the non-load-bearing rows
// of non_load_bearing_authz_read_entry_post_sod_policies_scan_test.go through the
// real harness: a fault on the scan's role reads (call #2) leaves the create a
// success with a Success=false sod.pre_existing_violations row and passes every
// oracle, a fault on the actor's own check (call #1) is refused, and a success under
// any other call number is still an oracle (c) violation.
func TestSoDPolicyCreate_ScanFault_IsRecordedNotFailed(t *testing.T) {
	for _, method := range []string{"GetUserRoleIDsAt", "GetUserGroupRoleIDsAt"} {
		for _, kind := range []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic} {
			t.Run(method+"#2/"+kind.String(), func(t *testing.T) {
				in, outcome, reason := driveFaultCase(t, sodPolicyCreateOp, method, 2, kind)
				if outcome != driveObserved {
					t.Fatalf("could not drive %s %s#2/%s (%s: %s): a pin that cannot run proves nothing", sodPolicyCreateOp, method, kind, outcome, reason)
				}
				if !in.result.Success {
					t.Fatalf("a %s on the scan after the policy committed was reported as a failure: %s", kind, in.result.Detail)
				}
				if !snapshotHasIncompleteSoDScanRow(in.after) {
					t.Errorf("the unfinished scan left no Success=false sod.pre_existing_violations row")
				}
				checkOraclesReporting(t, in)

				// The rows cover call #2 only: the same success attributed to the
				// actor's own check (#1), or to a call the op never makes (#3), is
				// still an oracle (c) violation.
				for _, nth := range []int{1, 3} {
					other := in
					other.nth = nth
					sink := &driveSink{t: t}
					checkOraclesReporting(sink, other)
					if !hasFinding(sink.findings, "ORACLE (c) VIOLATION") {
						t.Errorf("a success with %s#%d faulted is not flagged by oracle (c): the rows are wider than call #2 (%v)", method, nth, sink.findings)
					}
				}
			})
		}
		t.Run(method+"#1/error", func(t *testing.T) {
			in, outcome, reason := driveFaultCase(t, sodPolicyCreateOp, method, 1, faultstorage.KindError)
			if outcome != driveObserved {
				t.Fatalf("could not drive %s %s#1 (%s: %s)", sodPolicyCreateOp, method, outcome, reason)
			}
			if in.result.Success {
				t.Fatalf("a fault on the actor's own admin check produced a success: %s", in.result.Detail)
			}
			checkOraclesReporting(t, in)
		})
	}
}

// TestSoDPolicyCreate_IOFault_ActorCheckStaysClosed runs FuzzIOFaultOperations' sticky
// EIO over every statement ordinal of the op: the regression input (the scan's
// GetUserGroupRoleIDsAt#2) is green, and a sticky EIO that starts at the actor's own
// check (call #1 of either role read) is refused, not a success.
func TestSoDPolicyCreate_IOFault_ActorCheckStaysClosed(t *testing.T) {
	ref, w, pool := newIOFaultTestWorlds(t)
	sawScan, sawActor := false, false
	for at := 1; at <= 40; at++ {
		data := ioSeed(sodPolicyCreateOp, ioEIOBefore, at, true)
		if data == nil {
			t.Fatalf("op %s is not in opCatalog", sodPolicyCreateOp)
		}
		out, findings, notEval := runIOCase(t, ref, w, pool, data, nil)
		if notEval != "" {
			t.Fatalf("sticky EIO at %d was not evaluated: %s", at, notEval)
		}
		if !out.fired {
			break
		}
		for _, f := range findings {
			t.Errorf("sticky EIO at %d (%s#%d): %s", at, out.attr.method, out.attr.nth, f)
		}
		switch {
		case out.attr.nth == 1 && (out.attr.method == "GetUserRoleIDsAt" || out.attr.method == "GetUserGroupRoleIDsAt"):
			sawActor = true
			if out.success {
				t.Errorf("sticky EIO at the actor's own %s#1 produced a success", out.attr.method)
			}
		case out.attr.nth == 2 && out.attr.method == "GetUserGroupRoleIDsAt":
			sawScan = true
		}
	}
	if !sawActor || !sawScan {
		t.Fatalf("the sweep did not reach both the actor check (%v) and the scan (%v): the ordinals drifted", sawActor, sawScan)
	}
}

func snapshotHasIncompleteSoDScanRow(snap dbSnapshot) bool {
	for _, row := range snap.Tables["AuditEvent"].Rows {
		if strings.Contains(row, `"sod.pre_existing_violations"`) && strings.Contains(row, "did not finish") {
			return true
		}
	}
	return false
}

func hasFinding(findings []string, substr string) bool {
	for _, f := range findings {
		if strings.Contains(f, substr) {
			return true
		}
	}
	return false
}
