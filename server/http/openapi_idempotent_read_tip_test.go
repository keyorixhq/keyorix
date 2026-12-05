package http

// #5063: the nightly strict FuzzOpenAPIStateful failed on GET /audit/verify with
// chained_events 667 then 668 and every verdict field equal. The report carries the
// audit chain tip, which any audit row written between the two reads moves, so the
// idempotent-read oracle (oracle 5) must not compare the tip fields of that one
// operation. These drive the real oracle against a stub router, so they go red on a
// tree where the oracle still compares the tip, and they prove the oracle still
// fails when the verdict itself changes between two reads or when another operation
// shows the same keys.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tipRouter answers every request with a body built by body(callNumber).
func tipRouter(body func(n int) map[string]any) http.Handler {
	n := 0
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": body(n)})
	})
}

// runIdempotentOracle issues one GET through the stub and runs oracle 5 on it in
// sweep mode, returning the findings it recorded (sweep mode appends a finding to
// a file instead of failing the calling test).
func runIdempotentOracle(t *testing.T, opID string, body func(n int) map[string]any) string {
	t.Helper()
	findings := filepath.Join(t.TempDir(), "findings.log")
	t.Setenv("KEYORIX_OSF_FINDINGS", findings)
	prevSweep := osSweep
	osSweep = true
	osSweepSeen.Clear()
	t.Cleanup(func() { osSweep = prevSweep; osSweepSeen.Clear() })

	w := &osWorld{router: tipRouter(body)}
	o := &osOp{method: http.MethodGet, opID: opID, collection: "probe", tmpl: "/api/v1/probe"}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/probe", nil)
	rec := osExec(w, req)
	osOracleIdempotentRead(t, w, o, osPrincGlobalAdmin, req, rec)
	b, err := os.ReadFile(findings) // #nosec G304 -- a path under t.TempDir
	if err != nil {
		return ""
	}
	return string(b)
}

func auditVerifyBody(n int, valid bool) map[string]any {
	return map[string]any{
		"valid": valid, "status": "valid", "mode": "full", "checkpointed": false, "unchained_events": 0,
		"chained_events": 600 + n, "head_id": 600 + n, "head_hash": fmt.Sprintf("hash-%d", n),
	}
}

func TestIdempotentReadOracle_AuditVerifyTipMayMove(t *testing.T) {
	got := runIdempotentOracle(t, "verifyAuditChain", func(n int) map[string]any { return auditVerifyBody(n, true) })
	if got != "" {
		t.Fatalf("the audit chain tip moving between two verify reads is not a finding, got:\n%s", got)
	}
}

func TestIdempotentReadOracle_AuditVerifyVerdictStillCompared(t *testing.T) {
	got := runIdempotentOracle(t, "verifyAuditChain", func(n int) map[string]any { return auditVerifyBody(n, n == 1) })
	if !strings.Contains(got, "idem|verifyAuditChain") {
		t.Fatalf("a verify that flips its verdict between two reads must still be reported, got %q", got)
	}
}

func TestIdempotentReadOracle_TipKeysStayComparedOnOtherOps(t *testing.T) {
	got := runIdempotentOracle(t, "someOtherRead", func(n int) map[string]any { return auditVerifyBody(n, true) })
	if !strings.Contains(got, "idem|someOtherRead") {
		t.Fatalf("the tip exemption is scoped to verifyAuditChain; another op returning moving chained_events must still be reported, got %q", got)
	}
}
