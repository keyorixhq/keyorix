package vaultfidelity

import (
	"os/exec"
	"testing"
)

// TestRunRealSelfTest runs run-real-selftest.sh in the default `go test`. It covers run-real.sh's
// own logic with a stub server binary and stubbed curl/go: the token reaches the server through the
// environment only, a skipped or silent test run counts as a failure, an already-answering port is
// refused, and the server and work dir are cleaned up on every path. It does NOT start a real
// Vault/OpenBao (that is `run-real.sh` itself) and says nothing about the access mapping.
func TestRunRealSelfTest(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	out, err := exec.Command(bash, "run-real-selftest.sh").CombinedOutput() // #nosec G204 -- fixed in-repo script path
	if err != nil {
		t.Fatalf("run-real-selftest.sh failed: %v\n%s", err, out)
	}
}
