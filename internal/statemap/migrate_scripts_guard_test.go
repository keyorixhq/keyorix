package statemap

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// TestMigrateScripts_NoPipeIntoGrepQ runs scripts/migrate/pipefail-selftest.sh in the default
// `go test`. It guards scripts/migrate/sqlite-to-pg-check.sh against `<cmd> | grep -q ...` under
// `set -o pipefail` (grep -q exits at the first match, the left side dies of SIGPIPE on an output
// above the pipe buffer, and a healthy migration check is reported as a failure). It does NOT run
// the migration drill (that needs real binaries); it is a static scan plus a large-output case.
func TestMigrateScripts_NoPipeIntoGrepQ(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	script := filepath.Join(repoRoot(t), "scripts", "migrate", "pipefail-selftest.sh")
	out, err := exec.Command(bash, script).CombinedOutput() // #nosec G204 -- fixed in-repo script path
	if err != nil {
		t.Fatalf("scripts/migrate/pipefail-selftest.sh failed: %v\n%s", err, out)
	}
}
