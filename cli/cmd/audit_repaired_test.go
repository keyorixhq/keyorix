package cmd

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A repaired chain (rows modified after they were written and restored to their
// certified originals, `admin audit repair-row`) is neither valid nor broken: the text
// output says REPAIRED with the server's state_reason, --json carries the same status,
// and the exit code is the offline verifier's 5 with a message that has the reason.
func TestRunAuditVerify_RepairedPrintsTheStateReasonAndExits5(t *testing.T) {
	const reason = "the audit chain is repaired: seal #1 ... audit event(s) #18 ... approved by sec-officer"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"data":{"valid":false,"status":"repaired","state_reason":%q,"chained_events":9,"head_id":9,"head_hash":"h","checkpointed":true}}`, reason)
	}))
	defer srv.Close()
	setAuditCreds(t, srv)
	auditVerifyFull = false

	for _, asJSON := range []bool{false, true} {
		auditVerifyJSON = asJSON
		var err error
		out := captureStdout(t, func() { err = runAuditVerify(auditVerifyCmd, nil) })
		if asJSON {
			if !containsAll(out, `"status":"repaired"`, `"state_reason":"`+reason+`"`) {
				t.Fatalf("--json output = %q, want status repaired and the state_reason", out)
			}
		} else if !containsAll(out, "Audit chain: REPAIRED", "  repaired:         "+reason) {
			t.Fatalf("text output = %q, want REPAIRED and the state_reason", out)
		}
		if err == nil || !containsAll(err.Error(), "REPAIRED", reason) || strings.Contains(err.Error(), "FAILED") {
			t.Fatalf("json=%v: err = %v, want a REPAIRED error carrying the reason, not FAILED", asJSON, err)
		}
		if code, _ := classifyError(err, true); code != exitRepaired || exitRepaired != 5 {
			t.Fatalf("json=%v: exit code = %d, want 5 (the offline verifier's REPAIRED code)", asJSON, code)
		}
	}
	auditVerifyJSON = false
}
