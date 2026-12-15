package release_test

import (
	"os/exec"
	"testing"
)

// The shell release verifiers (verify-release.sh, install.sh, rc-gate.sh and
// airgap-proof/prepare-connected.sh) read a signed checksums.txt once and use
// only that private copy (#5536 class: an A-B-A swap between the signature
// check and the hash check must not be trusted). Their self-tests are the
// regression guard; these subtests make `go test ./...` run them, so an edit
// that re-reads the download directory's checksums.txt fails the PR that makes
// it. No network: every self-test builds its own release fixture.

func requireTools(t *testing.T) {
	t.Helper()
	for _, tool := range []string{"bash", "openssl", "make"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
}

func runSelfTest(t *testing.T, script string, args ...string) {
	t.Helper()
	out, err := exec.Command("bash", append([]string{script}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", script, args, err, out)
	}
	t.Logf("%s", out)
}

func TestShellVerifiersReadChecksumsOnce(t *testing.T) {
	requireTools(t)

	// case 4b: a swap after the signature check is refused, the control
	// installs the byte-identical manifest.
	t.Run("install.sh", func(t *testing.T) {
		runSelfTest(t, "./install-sh-selftest.sh")
	})

	// case red-swap: a candidate checksums.txt that changes while
	// verify-release.sh runs fails the gate.
	t.Run("rc-gate.sh", func(t *testing.T) {
		runSelfTest(t, "./rc-gate-selftest.sh")
	})

	// the verified list that step 6 carries is the signed copy, not a re-read.
	t.Run("verify-signed-checksums.sh", func(t *testing.T) {
		runSelfTest(t, "../airgap-proof/verify-signed-checksums-selftest.sh")
	})

	// the binaries are hashed as a private copy and only that copy is run, bundled and carried.
	t.Run("prepare-connected.sh", func(t *testing.T) {
		runSelfTest(t, "../airgap-proof/prepare-connected-copy-selftest.sh")
	})

	// case 19b (aba/abb swaps) and the source-count guard that
	// $ASSETS_DIR/checksums.txt appears exactly once. About two minutes, so
	// only the full `go test ./...` leg runs it.
	t.Run("verify-release.sh", func(t *testing.T) {
		if testing.Short() {
			t.Skip("verify-release.sh --self-test takes about two minutes; skipped in -short")
		}
		runSelfTest(t, "./verify-release.sh", "--self-test")
	})
}
