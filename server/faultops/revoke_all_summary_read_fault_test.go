// revoke_all_summary_read_fault_test.go — FAULT-TRIAGE-1. The incident kill switch
// (RevokeLeasesForConfig) reads the config after every revoke has committed, only to
// put its project on the dynamic_secret.bulk_revoke summary row. A panic in that read
// escaped: the leases were revoked (each with its dynamic_lease.revoked row), yet the
// caller got a bare 500 / Internal naming no lease and no summary row was written,
// which oracle (a) flagged (REST revoke-all, GetDynamicSecretConfig#4/panic). The read
// is best-effort now, so that call answers like its error kind always did.
package faultops

import (
	"fmt"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

func TestRevokeAllSummaryReadFault_ReportsTheRevokes(t *testing.T) {
	// The last GetDynamicSecretConfig call of each op is the summary read: REST reads
	// the config once in the handler and once per revoke before it.
	for _, c := range []struct {
		op          string
		summaryRead int
	}{
		{"REST POST /api/v1/dynamic-secrets/configs/{id}/revoke-all", 4},
		{"GRPC keyorix.v1.DynamicSecretService.RevokeAllLeases", 3},
	} {
		for _, kind := range []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic} {
			t.Run(fmt.Sprintf("%s/GetDynamicSecretConfig#%d/%s", c.op, c.summaryRead, kind), func(t *testing.T) {
				in, outcome, reason := driveFaultCase(t, c.op, "GetDynamicSecretConfig", c.summaryRead, kind)
				if outcome != driveObserved {
					t.Fatalf("could not drive the case (%s: %s): a pin that cannot run proves nothing", outcome, reason)
				}
				if !in.result.Success {
					t.Fatalf("the revokes committed, so the kill switch must report them, got %s", in.result.Detail)
				}
				if strings.HasPrefix(c.op, "REST") && !strings.Contains(in.result.Detail, `"revoked":1`) {
					t.Errorf("the answer must count the revoked lease, got %s", in.result.Detail)
				}
				if d := diffTables(in.refAfter, in.after); len(d) > 0 {
					// Only the summary row's project may differ from the fault-free run.
					if len(d) != 1 || d[0] != "AuditEvent" {
						t.Errorf("end state differs from the fault-free run in %v", d)
					}
				}
				sink := &driveSink{t: t}
				checkOraclesReporting(sink, in)
				for _, f := range sink.findings {
					t.Error(f)
				}
			})
		}
		// The call after the summary read never fires: the pin names the last read.
		t.Run(fmt.Sprintf("%s/GetDynamicSecretConfig#%d_never_fires", c.op, c.summaryRead+1), func(t *testing.T) {
			if _, outcome, _ := driveFaultCase(t, c.op, "GetDynamicSecretConfig", c.summaryRead+1, faultstorage.KindPanic); outcome == driveObserved {
				t.Fatalf("GetDynamicSecretConfig#%d fired: the summary read is not call #%d any more", c.summaryRead+1, c.summaryRead)
			}
		})
	}
}
