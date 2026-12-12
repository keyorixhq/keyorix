package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// RECKEY-INIT-1 leftover: NOTES.txt had no step for the admin recovery key. The step
// must send the sheet to a mounted volume, never /tmp or the server's own data
// directories, in the words the key ceremony refuses with (server/admin
// recovery_key_ceremony.go), and must not suggest a path the ceremony would refuse.
//
// Same harness as TestHelmNotesAdminStep (client dry run against the in-process fake
// API server; notes are only printed by `helm install`). Skips when helm is not
// installed. A pod run of the ceremony is pending the e2e VM.
func TestHelmNotesRecoveryKeyStep(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed -- skipping chart NOTES check")
	}
	chart := filepath.Join("..", "deploy", "helm", "keyorix")
	kubeconfig := fakeKube(t, nil)
	notes := func(t *testing.T, extra ...string) string {
		t.Helper()
		args := append([]string{"install", "kx", chart, "--dry-run=client", "--disable-openapi-validation", "--namespace", "kx-ns",
			"--set", "auth.masterPassword=x", "--set", "postgresql.auth.password=x"}, extra...)
		cmd := exec.Command("helm", args...) //nolint:gosec // fixed binary and chart path
		cmd.Env = append(os.Environ(), "KUBECONFIG="+kubeconfig)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("helm install --dry-run=client: %v\n%s", err, out)
		}
		_, after, ok := strings.Cut(string(out), "\nNOTES:\n")
		if !ok {
			t.Fatalf("no NOTES section in the dry-run output:\n%s", out)
		}
		return after
	}

	n := notes(t)
	for _, want := range []string{
		"4. Generate the admin recovery key now",
		"admin recovery-key rotate",
		"-n kx-ns exec -it deploy/kx-keyorix-server",
		"/recovery",
		"--recovery-key-file /recovery/<file name>",
		"--recipient <age1pq1...>",
		"is on the container's own",
		"is in memory (tmpfs)",
	} {
		if !strings.Contains(n, want) {
			t.Errorf("NOTES should contain %q:\n%s", want, n)
		}
	}
	for _, bad := range []string{"--recovery-key-file /tmp", "--output /tmp", "save it in /tmp", "/app/keys/recovery"} {
		if strings.Contains(n, bad) {
			t.Errorf("NOTES must not suggest %q:\n%s", bad, n)
		}
	}
	if strings.Contains(n, "/app/anchors, the server's own data") {
		t.Errorf("anchor directory is named as data only when anchor publication is on:\n%s", n)
	}

	t.Run("anchor directory is named as server data when publication is on", func(t *testing.T) {
		n := notes(t, "--set", "audit.anchorPublication.enabled=true")
		if !strings.Contains(n, "/app/anchors, the server's own data") {
			t.Errorf("the sheet must not go in the anchor directory, and the step should say so:\n%s", n)
		}
	})
}
