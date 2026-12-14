package demo_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// DEMO-SEED-DASHBOARD-1 item 1: after seed-demo.sh the dashboard's newest 8 activity rows were
// security.anomaly_acknowledged x6 + mfa/login, all by admin, and the ci-app read was not there.
// The REAL lib.sh functions run in the order the seed scripts call them (settle, then finish)
// against a fake server that keeps an audit trail: secret reads and acknowledgements append
// rows, GET /dashboard/activity returns them newest first. The presenter's own login (two rows)
// is added on top before the newest 8 are judged. Without demo_finish_activity the feed is all
// acknowledgements and the test fails.

const (
	finishAdminToken   = "fixture-admin-token-NOT-REAL-0123456789"
	finishMachineToken = "fixture-machine-token-NOT-REAL-0123456789"
)

type auditRow struct {
	ID        int    `json:"id"`
	EventType string `json:"eventType"`
	Actor     string `json:"actor"`
}

type fakeAudit struct {
	mu   sync.Mutex
	rows []auditRow // oldest first
}

func (a *fakeAudit) add(eventType, actor string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rows = append(a.rows, auditRow{ID: len(a.rows) + 1, EventType: eventType, Actor: actor})
}

func (a *fakeAudit) newest(n int) []auditRow {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []auditRow
	for i := len(a.rows) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, a.rows[i])
	}
	return out
}

func newFinishFake(t *testing.T) (*httptest.Server, *fakeAudit) {
	t.Helper()
	audit := &fakeAudit{}
	// What the seed's own traffic left behind before the settle step: admin writes, one machine read.
	for range 20 {
		audit.add("secret.created", "admin")
	}
	audit.add("secret.read", "ci-app")
	mux := http.NewServeMux()
	actor := func(r *http.Request) string {
		switch r.Header.Get("Authorization") {
		case "Bearer " + finishAdminToken:
			return "admin"
		case "Bearer " + finishMachineToken:
			return "ci-app"
		}
		return ""
	}
	mux.HandleFunc("/api/v1/system/info", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"data":{"uptime":"400s"}}`)
	})
	mux.HandleFunc("/api/v1/audit/anomalies", func(w http.ResponseWriter, r *http.Request) {
		var alerts []string
		for id := 1; id <= 6; id++ {
			alerts = append(alerts, fmt.Sprintf(`{"ID":%d,"AlertType":"new_user","Severity":"low","AccessedBy":"admin","SecretName":"s%d"}`, id, id))
		}
		_, _ = fmt.Fprintf(w, `{"data":{"alerts":[%s]}}`, strings.Join(alerts, ","))
	})
	mux.HandleFunc("/api/v1/audit/anomalies/", func(w http.ResponseWriter, r *http.Request) {
		audit.add("security.anomaly_acknowledged", actor(r))
		_, _ = fmt.Fprint(w, `{"data":{}}`)
	})
	mux.HandleFunc("/api/v1/secrets/", func(w http.ResponseWriter, r *http.Request) {
		a := actor(r)
		if a == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if _, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/api/v1/secrets/")); err != nil {
			http.NotFound(w, r)
			return
		}
		audit.add("secret.read", a)
		_, _ = fmt.Fprint(w, `{"data":{"value":"v"}}`)
	})
	mux.HandleFunc("/api/v1/dashboard/activity", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"items": audit.newest(n)}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, audit
}

func runSeedTail(t *testing.T, base, script string) string {
	t.Helper()
	lib, err := filepath.Abs("lib.sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", `. "$LIB" && `+script) // #nosec G204 -- fixed script text, test-controlled env
	cmd.Env = append(os.Environ(), "LIB="+lib, "BASE="+base, "ADMIN="+finishAdminToken, "MACH="+finishMachineToken,
		"DEMO_SERVER_LOG=", "DEMO_CONFIG=", "DEMO_SETTLE_POLL=1", "DEMO_SETTLE_HEARTBEAT=1", "DEMO_SETTLE_RETRY_SLEEP=1")
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	return string(raw)
}

func judgeFirstScreen(t *testing.T, audit *fakeAudit) (acks, machine int, rows []auditRow) {
	t.Helper()
	// The presenter signs in: two rows by admin land on top of whatever the seed left.
	audit.add("mfa.login_verified", "admin")
	audit.add("auth.login", "admin")
	rows = audit.newest(8)
	for _, r := range rows {
		if r.EventType == "security.anomaly_acknowledged" {
			acks++
		}
		if r.Actor == "ci-app" {
			machine++
		}
	}
	return acks, machine, rows
}

func TestSeedTail_DashboardNewestRowsAreSecretsAndMachineActivity(t *testing.T) {
	settleBoundTools(t)
	srv, audit := newFinishFake(t)
	out := runSeedTail(t, srv.URL, `demo_settle_anomalies "$BASE" "$ADMIN" && demo_finish_activity "$BASE" "$ADMIN" "$MACH"`)
	acks, machine, rows := judgeFirstScreen(t, audit)
	if acks != 0 {
		t.Errorf("%d of the newest 8 dashboard rows are security.anomaly_acknowledged: %+v\n%s", acks, rows, out)
	}
	if machine < 1 {
		t.Errorf("no machine-identity (ci-app) row among the newest 8: %+v\n%s", rows, out)
	}
	if strings.Contains(out, finishAdminToken) || strings.Contains(out, finishMachineToken) {
		t.Errorf("the output leaked a token:\n%s", out)
	}
}

// The control: the settle step alone (what the seeds did before) fails the same judgement, so the
// assertion above is not vacuous.
func TestSeedTail_SettleAloneFillsTheDashboardWithAcknowledgements(t *testing.T) {
	settleBoundTools(t)
	srv, audit := newFinishFake(t)
	runSeedTail(t, srv.URL, `demo_settle_anomalies "$BASE" "$ADMIN"`)
	acks, machine, rows := judgeFirstScreen(t, audit)
	if acks == 0 || machine != 0 {
		t.Errorf("control no longer reproduces the defect (acks=%d machine=%d): %+v", acks, machine, rows)
	}
}

// demo_finish_activity must run AFTER demo_settle_anomalies in both seed entry points (the
// acknowledgements are written by the settle step; anything before it is buried again).
func TestSeedScripts_FinishActivityRunsAfterSettle(t *testing.T) {
	for _, name := range []string{"seed-demo.sh", "up.sh"} {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		settle, finish := -1, -1
		for i, ln := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(ln, "demo_settle_anomalies ") {
				settle = i
			}
			if strings.HasPrefix(ln, "demo_finish_activity ") {
				finish = i
			}
		}
		if settle < 0 || finish < 0 || finish < settle {
			t.Errorf("%s: demo_settle_anomalies at line %d, demo_finish_activity at line %d; the finish call must follow the settle call", name, settle+1, finish+1)
		}
	}
}

// check.sh has its own minimal seed (seed_demo_org, the --postgres bring-up) that ends on
// demo_settle_anomalies with no demo_finish_activity, so its newest audit rows are exactly the
// acknowledgements. Every settle call outside lib.sh must be followed by a finish call, or
// check.sh's first-screen step must SKIP for every backend that is not the sqlite one.
func TestCheckScript_FirstScreenStepSkipsWhereSeedHasNoFinishActivity(t *testing.T) {
	b, err := os.ReadFile("check.sh")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	settle, finish := -1, -1
	for i, ln := range strings.Split(src, "\n") {
		trimmed := strings.TrimSpace(ln)
		if strings.HasPrefix(trimmed, "demo_settle_anomalies ") {
			settle = i
		}
		if strings.HasPrefix(trimmed, "demo_finish_activity ") {
			finish = i
		}
	}
	if settle < 0 || finish > settle {
		return // nothing buries the seed's closing traffic
	}
	_, body, ok := strings.Cut(src, "step_dashboard_first_screen() {")
	if !ok {
		t.Fatal("check.sh has no step_dashboard_first_screen")
	}
	head, _, _ := strings.Cut(body, "req GET")
	if !strings.Contains(head, `"$BACKEND" != "sqlite"`) || !strings.Contains(head, "return 0") {
		t.Errorf("check.sh calls demo_settle_anomalies (line %d) with no demo_finish_activity after it, and step_dashboard_first_screen does not SKIP when BACKEND != sqlite: the --postgres seed would fail the first-screen step", settle+1)
	}
}
