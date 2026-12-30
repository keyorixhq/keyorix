//go:build !windows

package release_test

import (
	"context"
	"errors"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// The shell release verifiers (verify-release.sh, install.sh, rc-gate.sh and
// airgap-proof/prepare-connected.sh) read a signed checksums.txt once and use
// only that private copy (#5536 class: an A-B-A swap between the signature
// check and the hash check must not be trusted). Their self-tests are the
// regression guard; these subtests make `go test ./...` run them, so an edit
// that re-reads the download directory's checksums.txt fails the PR that makes
// it. No network: every self-test builds its own release fixture.
//
// The self-tests are independent (own temp dir; only rc-gate uses fixed ports), so the subtests run
// in parallel and the slowest one (verify-release.sh, thousands of short subprocesses) sets the
// wall time. Each one is bounded: a hang fails that subtest with its name and the time it was given,
// instead of the whole package dying at go test's own -timeout with no subtest named. The script runs
// in its own process group and the whole group is killed at the bound: killing only bash would leave
// a descendant (a stub server, a $(curl ...)) holding the output pipe, and the wait would last until it
// exits on its own.

const (
	selfTestBound         = 15 * time.Minute // every self-test but verify-release.sh
	verifyReleaseSelfTest = 30 * time.Minute // verify-release.sh --self-test: slow on a machine with costly process spawns

	// the go test -timeout that must remain for verify-release.sh --self-test to be started at all
	minVerifyReleaseBudget = 20 * time.Minute

	// after the group is killed, how long to wait for the output pipe to close before giving up on it
	selfTestWaitDelay = 10 * time.Second
)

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
	runBoundedSelfTest(t, selfTestBound, script, args...)
}

func runBoundedSelfTest(t *testing.T, bound time.Duration, script string, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), bound)
	defer cancel()
	start := time.Now()
	cmd := exec.CommandContext(ctx, "bash", append([]string{script}, args...)...) //nolint:gosec // repo-local self-test scripts
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = selfTestWaitDelay
	out, err := cmd.CombinedOutput()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("%s %v did not finish within %s (it was stopped; this is a hang or a very slow machine, not a failed assertion). Output so far:\n%s", script, args, bound, out)
	}
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", script, args, err, out)
	}
	t.Logf("%s finished in %s\n%s", script, time.Since(start).Round(time.Second), out)
}

func TestShellVerifiersReadChecksumsOnce(t *testing.T) {
	requireTools(t)

	// case 4b: a swap after the signature check is refused, the control
	// installs the byte-identical manifest.
	t.Run("install.sh", func(t *testing.T) {
		t.Parallel()
		runSelfTest(t, "./install-sh-selftest.sh")
	})

	// case red-swap: a candidate checksums.txt that changes while
	// verify-release.sh runs fails the gate.
	t.Run("rc-gate.sh", func(t *testing.T) {
		t.Parallel()
		runSelfTest(t, "./rc-gate-selftest.sh")
	})

	// the verified list that step 6 carries is the signed copy, not a re-read.
	t.Run("verify-signed-checksums.sh", func(t *testing.T) {
		t.Parallel()
		runSelfTest(t, "../airgap-proof/verify-signed-checksums-selftest.sh")
	})

	// the binaries are hashed as a private copy and only that copy is run, bundled and carried.
	t.Run("prepare-connected.sh", func(t *testing.T) {
		t.Parallel()
		runSelfTest(t, "../airgap-proof/prepare-connected-copy-selftest.sh")
	})

	// case 19b (aba/abb swaps) and the source-count guard that
	// $ASSETS_DIR/checksums.txt appears exactly once. It is by far the slowest
	// self-test (minutes, more on a machine with costly process spawns), so only
	// the full `go test ./...` leg runs it; run it with -timeout 30m or more.
	t.Run("verify-release.sh", func(t *testing.T) {
		if testing.Short() {
			t.Skip("verify-release.sh --self-test takes minutes; skipped in -short")
		}
		// go test's default -timeout (10m) is shorter than this self-test: running it there would kill
		// the whole package at the deadline with no subtest named. Say so and skip instead.
		if d, ok := t.Deadline(); ok && time.Until(d) < minVerifyReleaseBudget {
			t.Skipf("verify-release.sh --self-test needs a go test -timeout of at least %s (this run has %s left): run `go test -timeout 30m ./scripts/release`", minVerifyReleaseBudget, time.Until(d).Round(time.Second))
		}
		t.Parallel()
		runBoundedSelfTest(t, verifyReleaseSelfTest, "./verify-release.sh", "--self-test")
	})
}
