package ci_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// These tests run scripts/guard-rollout-status.sh against a throwaway module
// with one report-only guard row. The nightly rollout job has no PostgreSQL, so
// a guard row for a Postgres variant skips there (2027-01-01: run 53163414377
// went red on "did not run"). A skip whose reason is the missing Postgres DSN
// is "not evaluated" (its row stays, the job is not red); every other skip, and
// every failure, must still fail the job.

const rolloutTest = "TestGuardUnderRollout"

// runRollout writes a module whose only test body is testBody, lists it as a
// rollout row and runs the script from that module's root.
func runRollout(t *testing.T, testBody string, extraEnv ...string) (stdout, stderr string, exit int) {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"go.mod":                       "module example.com/rollout\n\ngo 1.21\n",
		"pkg/guard_test.go":            "package pkg\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nvar _ = os.Getenv\n\nfunc " + rolloutTest + "(t *testing.T) {\n" + testBody + "\n}\n",
		"docs/guard-rollout.d/row.tsv": rolloutTest + "\tpkg\t#1\ttest row\n",
	}
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script, err := filepath.Abs(filepath.Join("..", "guard-rollout-status.sh"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", script) //nolint:gosec // this repo's own script
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=", "KEYORIX_TEST_PG_DSN=")
	cmd.Env = append(cmd.Env, extraEnv...)
	var so, se strings.Builder
	cmd.Stdout, cmd.Stderr = &so, &se
	err = cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		exit = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return so.String(), se.String(), exit
}

func verdictOf(t *testing.T, stdout string) string {
	t.Helper()
	f := strings.Split(strings.TrimSpace(stdout), "\t")
	if len(f) != 4 || f[0] != rolloutTest {
		t.Fatalf("want one verdict line for %s, got %q", rolloutTest, stdout)
	}
	return f[3]
}

func TestGuardRolloutStatus_PassAndFail(t *testing.T) {
	out, errOut, code := runRollout(t, "")
	if v := verdictOf(t, out); v != "pass" || code != 0 {
		t.Fatalf("passing guard: verdict %q exit %d\n%s", v, code, errOut)
	}
	out, errOut, code = runRollout(t, `t.Error("finding")`)
	if v := verdictOf(t, out); v != "fail" || code != 1 {
		t.Fatalf("failing guard: verdict %q exit %d\n%s", v, code, errOut)
	}
}

func TestGuardRolloutStatus_PostgresSkipIsNotEvaluatedNotRed(t *testing.T) {
	body := `if os.Getenv("KEYORIX_TEST_PG_DSN") == "" {
		t.Skipf("%s needs PostgreSQL: environment variable KEYORIX_TEST_PG_DSN is not set", t.Name())
	}`
	out, errOut, code := runRollout(t, body)
	if v := verdictOf(t, out); v != "skip-needs-pg" || code != 0 {
		t.Fatalf("Postgres-gated skip: verdict %q exit %d, want skip-needs-pg exit 0\n%s", v, code, errOut)
	}
	if !strings.Contains(errOut, "not evaluated") {
		t.Fatalf("the skip must be said out loud on stderr, got:\n%s", errOut)
	}
	// With a DSN the same guard is run for real: a pass is a pass.
	out, errOut, code = runRollout(t, body, "KEYORIX_TEST_PG_DSN=postgres://unused")
	if v := verdictOf(t, out); v != "pass" || code != 0 {
		t.Fatalf("Postgres guard with a DSN: verdict %q exit %d\n%s", v, code, errOut)
	}
}

func TestGuardRolloutStatus_OtherSkipsStayRed(t *testing.T) {
	out, errOut, code := runRollout(t, `t.Skip("renamed fixture missing")`)
	if v := verdictOf(t, out); v != "fail" || code != 1 {
		t.Fatalf("a skip for another reason: verdict %q exit %d, want fail exit 1\n%s", v, code, errOut)
	}
}
