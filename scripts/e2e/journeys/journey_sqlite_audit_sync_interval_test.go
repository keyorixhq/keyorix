//go:build e2e

package journeys

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/scripts/e2e/harness"
)

// TestJourney_SQLiteStandardAuditSyncInterval is ADR-112 Amendment 8,
// Decision 1 as an operator meets it: a SQLite server at audit_durability
// standard with audit_sync_interval 100ms discloses a secret a few times
// (read audits committed on the synchronous=NORMAL connection), GET
// /api/v1/system/info reports security.audit_sync with the interval and, within
// a few intervals, nothing pending and at least one sync, never failed closed;
// after the server stops, offline verify-audit is VALID.
func TestJourney_SQLiteStandardAuditSyncInterval(t *testing.T) {
	serverBin, cliBin := harness.BuildBinaries(t)
	s := harness.StartServer(t, serverBin, harness.DBBackend{
		Name: "sqlite",
		ConfigExtra: "storage:\n  type: sqlite\n  database:\n    path: keyorix.db\n" +
			"    audit_durability: standard\n    audit_sync_interval: 100ms\n" +
			"  encryption:\n    enabled: true\n    dek_path: keys/dek.key\n    salt_path: keys/kek.salt\n",
	})
	t.Cleanup(s.Close)
	adminToken := mfaLogin(t, s, "smoketestadmin", harness.BootstrapAdminPassword)
	aEnv := adminEnv(s, adminToken)

	const proj, name = "auditsync-proj", "auditsync-secret"
	runCLI(t, cliBin, aEnv, "project", "create", "--name", proj)
	pid := projectID(t, s, adminToken, proj)
	eid := environmentID(t, s, adminToken, pid, "development")
	restExpect(t, s, adminToken, http.MethodPost, "/api/v1/secrets", map[string]interface{}{
		"name": name, "value": "auditsync-value", "project_id": pid, "environment_id": eid, "type": "generic",
	}, http.StatusCreated)
	for range 5 {
		restExpect(t, s, adminToken, http.MethodGet, "/api/v1/secrets/value?ref="+proj+"/development/"+name, nil, http.StatusOK)
	}

	type auditSync struct {
		IntervalMS           int64  `json:"interval_ms"`
		Pending              bool   `json:"pending"`
		SyncsTotal           uint64 `json:"syncs_total"`
		FailuresTotal        uint64 `json:"failures_total"`
		FailedClosedToStrict bool   `json:"failed_closed_to_strict"`
	}
	read := func() (string, *auditSync) {
		t.Helper()
		env := restExpect(t, s, adminToken, http.MethodGet, "/api/v1/system/info", nil, http.StatusOK)
		var d struct {
			Security struct {
				AuditDurability string     `json:"audit_durability"`
				AuditSync       *auditSync `json:"audit_sync"`
			} `json:"security"`
		}
		if err := json.Unmarshal(env.Data, &d); err != nil {
			t.Fatalf("decode system info: %v\n%s", err, env.Raw)
		}
		return d.Security.AuditDurability, d.Security.AuditSync
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		level, st := read()
		if level != "standard" || st == nil {
			t.Fatalf("system info: audit_durability %q, audit_sync %+v; want standard and a sync status", level, st)
		}
		if st.IntervalMS != 100 || st.FailedClosedToStrict || st.FailuresTotal != 0 {
			t.Fatalf("audit_sync = %+v; want interval 100ms, no failure", *st)
		}
		if !st.Pending && st.SyncsTotal >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the read audits were not synced within 10s: %+v", *st)
		}
		time.Sleep(50 * time.Millisecond)
	}

	s.Close()
	out, err := harness.RunAdminCmd(serverBin, s.Dir, s.Env, "verify-audit", "--config", s.ConfigPath)
	if err != nil || !strings.Contains(out, "Verdict: VALID") {
		t.Fatalf("verify-audit after the run: err %v\n%s", err, out)
	}
}
