package demo_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// DEMO-SEED-DASHBOARD-1 item 2: the settle step used to wait for server uptime 320 s whenever it
// could not find the "Anomaly detection: first pass in" log line (seed-demo.sh run against a server
// that a process manager started, so its log is not STATE_DIR/server.log; observed 294 s of waiting
// on a demo whose config says schedule: 15s). The config bounds the first pass, so the wait must
// follow it. The REAL lib.sh functions run against a fake server that reports a fixed uptime, so
// the pre-fix code (need=320) never leaves its wait loop and the test's own deadline fails it.

func settleBoundTools(t *testing.T) {
	t.Helper()
	for _, tool := range []string{"python3", "curl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not available", tool)
		}
	}
}

// settleFake serves /system/info with a constant uptime and one acknowledgeable alert.
func settleFake(t *testing.T, uptime string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var acks atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/system/info", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+settleToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = fmt.Fprintf(w, `{"data":{"uptime":%q}}`, uptime)
	})
	mux.HandleFunc("/api/v1/audit/anomalies", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"data":{"alerts":[{"ID":7,"AlertType":"new_user","Severity":"low","AccessedBy":"admin","SecretName":"stripe-api-key"}]}}`)
	})
	mux.HandleFunc("/api/v1/audit/anomalies/7/acknowledge", func(w http.ResponseWriter, r *http.Request) {
		acks.Add(1)
		_, _ = fmt.Fprint(w, `{"data":{}}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &acks
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// runSettle runs demo_settle_anomalies with the given extra env under a hard deadline.
func runSettle(t *testing.T, base string, env ...string) (string, error) {
	t.Helper()
	lib, err := filepath.Abs("lib.sh")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	// set -euo pipefail like every production caller (seed-demo.sh, up.sh, check.sh): an unset
	// variable read inside the function must fail here too, not only in production.
	cmd := exec.CommandContext(ctx, "bash", "-c", `set -euo pipefail; . "$LIB" && demo_settle_anomalies "$BASE" "$TOK"`) // #nosec G204 -- fixed script, test-controlled env
	// A clean env for the knobs under test: nothing leaks in from the developer's shell.
	cmd.Env = append(os.Environ(), "LIB="+lib, "BASE="+base, "TOK="+settleToken,
		"DEMO_SERVER_LOG=", "DEMO_CONFIG=",
		"DEMO_SETTLE_POLL=1", "DEMO_SETTLE_HEARTBEAT=1", "DEMO_SETTLE_RETRY_SLEEP=1")
	cmd.Env = append(cmd.Env, env...)
	raw, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return string(raw), fmt.Errorf("still waiting after 25 s (the settle wait did not follow the config): %w", ctx.Err())
	}
	return string(raw), err
}

const demoConfigSchedule15s = `server:
  http:
    port: "18490"
anomaly_alerts:
  enabled: true
  schedule: 15s
break_glass:
  enabled: true
`

// The native demo's config says schedule: 15s, so the first pass is at most 60 s + 15 s after
// start. A server that has been up 100 s (past 75 s + 20 s margin) must settle at once, whether
// the log has no first-pass line or the variable naming the log is unset altogether.
func TestSettleAnomalies_BoundFromConfigWhenLogHasNoFirstPassLine(t *testing.T) {
	settleBoundTools(t)
	cfg := writeFile(t, "keyorix.yaml", demoConfigSchedule15s)
	emptyLog := writeFile(t, "server.log", "2026/12/14 11:15:39 Keyorix: something unrelated\n")
	cases := map[string][]string{
		"log without the line":    {"DEMO_SERVER_LOG=" + emptyLog, "DEMO_CONFIG=" + cfg},
		"log variable not set":    {"DEMO_CONFIG=" + cfg},
		"log path does not exist": {"DEMO_SERVER_LOG=" + filepath.Join(t.TempDir(), "nope.log"), "DEMO_CONFIG=" + cfg},
	}
	for name, env := range cases {
		t.Run(name, func(t *testing.T) {
			srv, acks := settleFake(t, "100s")
			out, err := runSettle(t, srv.URL, env...)
			if err != nil {
				t.Fatalf("settle did not finish: %v\n%s", err, out)
			}
			if !strings.Contains(out, "bounding the wait from") || !strings.Contains(out, "at most 75s after start") {
				t.Errorf("no config-bound line (want a 75 s bound for schedule 15s):\n%s", out)
			}
			if strings.Contains(out, "must reach 320s") {
				t.Errorf("fell back to the 320 s worst case although the config bounds the first pass:\n%s", out)
			}
			if acks.Load() != 1 {
				t.Errorf("acknowledged %d alerts, want 1:\n%s", acks.Load(), out)
			}
		})
	}
}

// The log line, when present, is still the most exact source and beats the config.
func TestSettleAnomalies_LogLineBeatsConfig(t *testing.T) {
	settleBoundTools(t)
	cfg := writeFile(t, "keyorix.yaml", demoConfigSchedule15s)
	log := writeFile(t, "server.log", "2026/12/14 11:15:39 Anomaly detection: first pass in 1m5s, then every 15s\n")
	srv, _ := settleFake(t, "90s") // 65 s + 20 s = 85 s <= 90 s
	out, err := runSettle(t, srv.URL, "DEMO_SERVER_LOG="+log, "DEMO_CONFIG="+cfg)
	if err != nil {
		t.Fatalf("settle did not finish: %v\n%s", err, out)
	}
	if strings.Contains(out, "bounding the wait from") {
		t.Errorf("used the config bound although the log carried the exact delay:\n%s", out)
	}
}

// No log line and no schedule in the config (the server default, 1 h, gives up to 5 min): the
// 320 s worst case stays, and the output says why it waits that long.
func TestSettleAnomalies_WorstCaseKeptWithoutAnySource(t *testing.T) {
	settleBoundTools(t)
	cfg := writeFile(t, "keyorix.yaml", "anomaly_alerts:\n  enabled: true\n")
	srv, _ := settleFake(t, "330s")
	out, err := runSettle(t, srv.URL, "DEMO_CONFIG="+cfg)
	if err != nil {
		t.Fatalf("settle did not finish: %v\n%s", err, out)
	}
	if !strings.Contains(out, "no first-pass line in the server log and no anomaly_alerts.schedule in the config; waiting the worst case (320s") {
		t.Errorf("the worst-case fallback is not announced:\n%s", out)
	}
}

func TestFirstPassBoundSeconds(t *testing.T) {
	settleBoundTools(t)
	lib, err := filepath.Abs("lib.sh")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct{ name, yaml, want string }{
		{"15s", "anomaly_alerts:\n  enabled: true\n  schedule: 15s\n", "75"},
		{"quoted with comment", "anomaly_alerts:\n  schedule: \"30s\"  # demo\n", "90"},
		{"1h is capped at the 4 min jitter ceiling", "anomaly_alerts:\n  schedule: 1h\n", "300"},
		{"10m", "anomaly_alerts:\n  schedule: 10m\n", "300"},
		{"no schedule", "anomaly_alerts:\n  enabled: true\n", ""},
		{"no anomaly block", "server:\n  schedule: 15s\n", ""},
		{"schedule of another block is ignored", "anomaly_alerts:\n  enabled: true\nbackup:\n  schedule: 15s\n", ""},
		{"unparseable", "anomaly_alerts:\n  schedule: nightly\n", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := writeFile(t, "keyorix.yaml", c.yaml)
			cmd := exec.Command("bash", "-c", `. "$LIB" && demo_first_pass_bound_seconds "$F"`) // #nosec G204 -- fixed script, test-controlled env
			cmd.Env = append(os.Environ(), "LIB="+lib, "F="+f)
			raw, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, raw)
			}
			if got := strings.TrimSpace(string(raw)); got != c.want {
				t.Errorf("bound = %q, want %q", got, c.want)
			}
		})
	}
	t.Run("missing file", func(t *testing.T) {
		cmd := exec.Command("bash", "-c", `. "$LIB" && demo_first_pass_bound_seconds /nonexistent/keyorix.yaml`) // #nosec G204 -- fixed script
		cmd.Env = append(os.Environ(), "LIB="+lib)
		raw, err := cmd.CombinedOutput()
		if err != nil || strings.TrimSpace(string(raw)) != "" {
			t.Errorf("want empty output and exit 0, got %v %q", err, raw)
		}
	})
}
