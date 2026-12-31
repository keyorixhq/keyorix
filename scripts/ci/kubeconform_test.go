package ci_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// RC-PATH-TAILS-1: scripts/ci/kubeconform.sh reads the chart's Kubernetes schemas from
// scripts/ci/kubeconform-schemas/ instead of raw.githubusercontent.com (the scheduled CI run of
// 2026-12-25 failed on that download: Valid 8, Errors 9 of 17). These tests run it with
// KUBECONFORM_OFFLINE=1, so a pass proves the vendored set is enough with no network at all.

const schemaDir = "kubeconform-schemas/v1.29.0-standalone-strict"

// The SHA-256 of every vendored schema, equal to what kubeconform 0.8.0 downloads from
// yannh/kubernetes-json-schema for the same name.
var vendoredSchemas = map[string]string{
	"configmap-v1.json":                "1db2c4fecb34d1cf4c5a95b8eb85c45a6c5da1700a3b3992f6fea1ca3f9185b0",
	"deployment-apps-v1.json":          "41594d989218dbfe12190b332eb26dcc1b2474ad920e8d150d7630a0d0fb7d9e",
	"ingress-networking-v1.json":       "44b31b26dde54204cf60370b9d6c7a2bc241ff41aebd2732feb2c7a59f97fd1b",
	"networkpolicy-networking-v1.json": "d5220881be8889f79a047e9902f984017d291f8d8c26b0d132c0f3c94b5a871d",
	"persistentvolumeclaim-v1.json":    "fe633d17fbcbb40a90daa8e23ee47b4879e692bb37114174eebccd00c775ae04",
	"pod-v1.json":                      "1f7702d99f87dedefb2bfeadf99170947921200328d35524d5d37650b43e26f1",
	"secret-v1.json":                   "5268ec66a32ead60c5ef8ceba0a8b19ffa096d9781bf7b2cd3b0e5d7f29e6c77",
	"service-v1.json":                  "3788afa5070e22cfeb3e48d02562e3bb71ccd7b632d84b94a505a05bab1abf4c",
}

const validDeployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  replicas: 1
  selector:
    matchLabels: {app: web}
  template:
    metadata:
      labels: {app: web}
    spec:
      containers:
        - name: web
          image: example.invalid/web:1
`

func requireKubeconform(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("kubeconform")
	if err != nil {
		t.Skip("kubeconform not installed: the vendored schemas are not exercised here (the CI helm-chart job installs it)")
	}
	return bin
}

// runKubeconformSh feeds manifest on stdin to scripts/ci/kubeconform.sh in offline mode.
func runKubeconformSh(t *testing.T, bin, manifest string) (string, error) {
	t.Helper()
	cmd := exec.Command("bash", "kubeconform.sh", "-strict", "-summary", "-kubernetes-version", "1.29.0") //nolint:gosec // this repo's own script
	cmd.Env = append(os.Environ(), "KUBECONFORM_OFFLINE=1", "KUBECONFORM_BIN="+bin)
	cmd.Stdin = strings.NewReader(manifest)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestKubeconformSchemasUnchanged(t *testing.T) {
	entries, err := os.ReadDir(schemaDir)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			continue // .DS_Store and other local dotfiles are not vendored schemas
		}
		want, ok := vendoredSchemas[e.Name()]
		if !ok {
			t.Errorf("%s/%s is not in vendoredSchemas: add its SHA-256 to this test", schemaDir, e.Name())
			continue
		}
		seen[e.Name()] = true
		b, err := os.ReadFile(filepath.Join(schemaDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		if got := hex.EncodeToString(sum[:]); got != want {
			t.Errorf("%s changed: sha256 %s, want %s (vendored schemas are copied unchanged, see kubeconform-schemas/README.md)", e.Name(), got, want)
		}
	}
	for name := range vendoredSchemas {
		if !seen[name] {
			t.Errorf("%s/%s is listed in vendoredSchemas but missing", schemaDir, name)
		}
	}
}

func TestKubeconformShVendoredSchemaValidates(t *testing.T) {
	bin := requireKubeconform(t)

	// green: a valid Deployment passes with no network.
	out, err := runKubeconformSh(t, bin, validDeployment)
	if err != nil || !strings.Contains(out, "Valid: 1, Invalid: 0, Errors: 0") {
		t.Fatalf("valid Deployment: %v\n%s", err, out)
	}

	// red: the same Deployment with a field the schema does not know is Invalid (-strict), so the
	// vendored schema is really consulted and a pass above is not "nothing was checked".
	out, err = runKubeconformSh(t, bin, validDeployment+"  bogusField: 1\n")
	if err == nil || !strings.Contains(out, "Invalid: 1") {
		t.Fatalf("Deployment with an unknown field must be Invalid, got err=%v\n%s", err, out)
	}
}

func TestKubeconformShOfflineMissingSchemaFails(t *testing.T) {
	bin := requireKubeconform(t)
	// ServiceAccount has no vendored schema: offline it must FAIL, never be skipped as valid.
	out, err := runKubeconformSh(t, bin, "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: x\n")
	if err == nil {
		t.Fatalf("a kind without a vendored schema passed offline:\n%s", out)
	}
	if !strings.Contains(out, "Errors: 1") {
		t.Fatalf("expected one error naming the missing schema, got:\n%s", out)
	}
}

func TestKubeconformShPassesArgumentsAndOrder(t *testing.T) {
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	fake := filepath.Join(dir, "kubeconform")
	script := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > " + argsFile + "\n"
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil { //nolint:gosec // test-only fake, must be executable
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "kubeconform.sh", "-strict", "-kubernetes-version", "1.29.0") //nolint:gosec // this repo's own script
	cmd.Env = append(os.Environ(), "KUBECONFORM_BIN="+fake, "KUBECONFORM_OFFLINE=")
	cmd.Stdin = strings.NewReader(validDeployment)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	b, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSpace(string(b)), "\n")
	// vendored location first, the default remote one second, the caller's flags unchanged after them.
	if len(got) != 7 || got[0] != "-schema-location" || !strings.Contains(got[1], "kubeconform-schemas/{{ .NormalizedKubernetesVersion }}-standalone{{ .StrictSuffix }}/") ||
		got[2] != "-schema-location" || got[3] != "default" || strings.Join(got[4:], " ") != "-strict -kubernetes-version 1.29.0" {
		t.Fatalf("unexpected kubeconform arguments:\n%s", b)
	}
}

// fakeKubeconform writes a stand-in kubeconform that prints its stdin and arguments and exits 0, so a
// non-zero exit can only come from kubeconform.sh itself.
func fakeKubeconform(t *testing.T) string {
	t.Helper()
	fake := filepath.Join(t.TempDir(), "kubeconform")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\necho \"fake-kubeconform args: $*\"\ncat\n"), 0o700); err != nil { //nolint:gosec // test-only fake, must be executable
		t.Fatal(err)
	}
	return fake
}

// A failed `helm template ... | kubeconform.sh` pipes nothing. kubeconform alone reports "0 resource
// found", exit 0, so the wrapper must refuse empty (or whitespace-only) stdin, and never run kubeconform.
func TestKubeconformShEmptyInputFails(t *testing.T) {
	fake := fakeKubeconform(t)
	for name, stdin := range map[string]string{"empty": "", "whitespace": " \n\t\n"} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command("bash", "kubeconform.sh", "-strict", "-summary", "-kubernetes-version", "1.29.0") //nolint:gosec // this repo's own script
			cmd.Env = append(os.Environ(), "KUBECONFORM_OFFLINE=1", "KUBECONFORM_BIN="+fake)
			cmd.Stdin = strings.NewReader(stdin)
			out, err := cmd.CombinedOutput()
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != 2 {
				t.Fatalf("empty stdin must exit 2, got err=%v\n%s", err, out)
			}
			if !strings.Contains(string(out), "empty input: nothing to validate (did the render fail?)") {
				t.Fatalf("missing the empty-input message:\n%s", out)
			}
			if strings.Contains(string(out), "fake-kubeconform") {
				t.Fatalf("kubeconform ran on empty input:\n%s", out)
			}
		})
	}

	// non-empty stdin reaches kubeconform byte for byte.
	cmd := exec.Command("bash", "kubeconform.sh", "-strict", "-kubernetes-version", "1.29.0") //nolint:gosec // this repo's own script
	cmd.Env = append(os.Environ(), "KUBECONFORM_OFFLINE=1", "KUBECONFORM_BIN="+fake)
	cmd.Stdin = strings.NewReader(validDeployment)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), validDeployment) {
		t.Fatalf("stdin not passed through: %v\n%s", err, out)
	}

	// with a file argument kubeconform reads the file, not stdin: an empty stdin is not refused.
	file := filepath.Join(t.TempDir(), "m.yaml")
	if err := os.WriteFile(file, []byte(validDeployment), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command("bash", "kubeconform.sh", "-strict", "-kubernetes-version", "1.29.0", file) //nolint:gosec // this repo's own script
	cmd.Env = append(os.Environ(), "KUBECONFORM_OFFLINE=1", "KUBECONFORM_BIN="+fake)
	cmd.Stdin = strings.NewReader("")
	out, err = cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "fake-kubeconform args:") || !strings.Contains(string(out), file) {
		t.Fatalf("file argument with empty stdin: %v\n%s", err, out)
	}
}

// The three renders the CI helm-chart job validates (ci.yml, "Render + schema-validate"), run with
// no network: every kind the chart renders must have a vendored schema. A new kind in the chart
// fails here naming it, instead of failing a scheduled CI run on a download.
func TestKubeconformShChartRendersValidateOffline(t *testing.T) {
	bin := requireKubeconform(t)
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm not installed: the chart is not rendered here (the CI helm-chart job has it)")
	}
	chart := filepath.Join("..", "..", "deploy", "helm", "keyorix")
	renders := map[string][]string{
		"bundled-db":     {"--set", "auth.masterPassword=ci", "--set", "postgresql.auth.password=ci", "--set", "auth.adminPassword=Ci-Render-Only-Pw1!", "--set", "ingress.enabled=true"},
		"external-db":    {"--set", "auth.masterPassword=ci", "--set", "postgresql.enabled=false", "--set", "externalDatabase.host=db.example.com", "--set", "externalDatabase.password=ci"},
		"secureBaseline": {"--set", "auth.masterPassword=ci", "--set", "postgresql.auth.password=ci", "--set", "auth.adminPassword=Ci-Render-Only-Pw1!", "--set", "secureBaseline.enabled=true"},
	}
	for name, sets := range renders {
		t.Run(name, func(t *testing.T) {
			rendered, err := exec.Command(helm, append([]string{"template", "kx", chart}, sets...)...).Output() //nolint:gosec // helm from PATH, fixed args
			if err != nil {
				t.Fatalf("helm template: %v", err)
			}
			out, err := runKubeconformSh(t, bin, string(rendered))
			if err != nil || !strings.Contains(out, "Invalid: 0, Errors: 0") {
				t.Fatalf("render %s does not validate offline (a kind without a vendored schema? see scripts/ci/kubeconform-schemas/README.md): %v\n%s", name, err, out)
			}
		})
	}
}
