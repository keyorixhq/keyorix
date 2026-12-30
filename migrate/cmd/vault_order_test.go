package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// fakeVaultKV1Fields serves a KV v1 mount "secret" with leaves listed in the given order;
// every leaf holds the same several fields, so the walk yields one entry per field.
func fakeVaultKV1Fields(t *testing.T, leaves ...string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts/"):
			_, _ = w.Write([]byte(`{"data":{"path":"secret/","options":{"version":"1"}}}`))
		case r.URL.Path == "/v1/secret" && r.URL.Query().Get("list") == "true":
			keys, _ := json.Marshal(leaves)
			_, _ = w.Write([]byte(`{"data":{"keys":` + string(keys) + `}}`))
		case strings.HasPrefix(r.URL.Path, "/v1/secret/"):
			_, _ = w.Write([]byte(`{"data":{"user":"u","pass":"p","host":"h","port":"1","db":"d","token":"t","region":"r"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// runVaultDryReport is runVaultDry with a --report file; it returns the stdout plan lines'
// source column and the report's "source" values, each in output order.
func runVaultDryReport(t *testing.T, vaultURL, keyorixURL string) (planSources, reportSources []string) {
	t.Helper()
	t.Setenv(caFileEnv, "")
	t.Setenv("VAULT_TOKEN", "")
	t.Setenv("KEYORIX_TOKEN", "")
	reportPath := filepath.Join(t.TempDir(), "report.jsonl")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = w
	runErr := Execute([]string{
		"vault", "--apply=false", "--force=false", "--report=" + reportPath,
		"--server", keyorixURL, "--token", "kx_pat_abc123rest", "--project", "1", "--environment", "1",
		"--vault-addr", vaultURL, "--vault-token", "vt", "--vault-mount", "secret", "--vault-path", "",
	}, io.Discard, io.Discard)
	os.Stdout = orig
	_ = w.Close()
	out, _ := io.ReadAll(r)
	if runErr != nil {
		t.Fatalf("dry run: %v\n%s", runErr, out)
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		if f := strings.Fields(line); len(f) >= 3 && strings.HasPrefix(f[1], "vault:") {
			planSources = append(planSources, f[1])
		}
	}
	raw, err := os.ReadFile(reportPath) // #nosec G304 -- a path the test just made
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
		var l struct {
			Source string `json:"source"`
		}
		if err := json.Unmarshal([]byte(line), &l); err != nil {
			t.Fatalf("report line %q: %v", line, err)
		}
		reportSources = append(reportSources, l.Source)
	}
	return planSources, reportSources
}

// F8 (PILOT-WALK-6): the plan and the JSONL report listed items in an order that changed between
// runs on identical input (a secret's fields come out of a map; the leaves arrive in whatever
// order the server lists them). Both must be sorted by key, whatever order the input arrives in.
func TestVaultPlanAndReportAreSortedByKey_ShuffledInput(t *testing.T) {
	keyorix := fakeKeyorixLookups(t, "").URL
	for _, leaves := range [][]string{
		{"zeta", "alpha", "mid"},
		{"mid", "zeta", "alpha"},
		{"alpha", "mid", "zeta"},
	} {
		for run := range 8 { // map iteration order differs run to run
			planSources, reportSources := runVaultDryReport(t, fakeVaultKV1Fields(t, leaves...).URL, keyorix)
			if len(planSources) != 21 || len(reportSources) != 21 {
				t.Fatalf("leaves %v: want 21 items in the plan and the report, got %d and %d", leaves, len(planSources), len(reportSources))
			}
			if !sort.StringsAreSorted(planSources) {
				t.Fatalf("leaves %v run %d: plan lines are not sorted by key:\n%s", leaves, run, strings.Join(planSources, "\n"))
			}
			if !slices.Equal(planSources, reportSources) {
				t.Fatalf("leaves %v run %d: the report order differs from the plan order:\nplan:\n%s\nreport:\n%s",
					leaves, run, strings.Join(planSources, "\n"), strings.Join(reportSources, "\n"))
			}
		}
	}
}
