package deploy

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Helpers shared by the HELM-GUARD-TESTS-1 tests (helm_operator_scope_test.go,
// helm_k8s_sync_required_test.go, helm_main_chart_guards_test.go): every `fail` /
// `required` the charts promise is refused by a test that names the message.
//
// hgChart resolves a chart directory. HELM_GUARD_CHARTS_DIR (a directory holding
// copies of keyorix, keyorix-operator and keyorix-k8s-sync) points the tests at a
// mutated copy of the charts, which is how the red proof removes one guard at a
// time without touching the real templates. Unset, the tests render the real charts.
func hgChart(name string) string {
	root := os.Getenv("HELM_GUARD_CHARTS_DIR")
	if root == "" {
		root = filepath.Join("..", "deploy", "helm")
	}
	return filepath.Join(root, name)
}

// hgRender runs `helm template kx <chart> <args...>` and returns stdout+stderr and the
// exit error. Skips when helm is absent, like the other chart tests.
func hgRender(t *testing.T, chart string, args ...string) (string, error) {
	t.Helper()
	requireHelm(t)
	full := append([]string{"template", "kx", hgChart(chart)}, args...)
	var out bytes.Buffer
	cmd := exec.Command("helm", full...) //nolint:gosec // fixed binary, chart path and test-owned flags
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

// hgMain renders the main chart with the two credentials every render needs.
func hgMain(t *testing.T, args ...string) (string, error) {
	t.Helper()
	base := []string{"--set", "auth.masterPassword=x", "--set", "postgresql.auth.password=x"}
	return hgRender(t, "keyorix", append(base, args...)...)
}

// hgSets turns "a=b" strings into repeated --set flags.
func hgSets(sets ...string) []string {
	var args []string
	for _, s := range sets {
		args = append(args, "--set", s)
	}
	return args
}

// hgRefused requires a non-zero exit AND every message fragment in the output.
func hgRefused(t *testing.T, out string, err error, wants ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("render succeeded, want a refusal containing %q:\n%s", wants, out)
	}
	for _, w := range wants {
		if !strings.Contains(out, w) {
			t.Errorf("refusal does not contain %q:\n%s", w, out)
		}
	}
}

// hgRendered requires a zero exit (the allowed path is not over-blocked).
func hgRendered(t *testing.T, out string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("an allowed shape must render: %v\n%s", err, out)
	}
}

// hgValuesFile writes a values file and returns its path.
func hgValuesFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
