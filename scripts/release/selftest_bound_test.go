//go:build !windows

package release_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The bound in runBoundedSelfTest must stop a hang in a descendant of the self-test script, not only
// in bash itself: a stub server or a $(curl ...) that never exits keeps the output pipe open, and
// killing bash alone leaves the wait blocked until that descendant exits on its own.
//
// runBoundedSelfTest reports through t.Fatalf, so the probe below runs it in a child copy of this
// test binary and this test judges the child from outside: how long it took, what it printed, and
// whether the descendant is gone.

const boundProbeEnv = "KX_BOUND_PROBE_SCRIPT"

func TestRunBoundedSelfTestProbe(t *testing.T) {
	script := os.Getenv(boundProbeEnv)
	if script == "" {
		t.Skip("helper for TestRunBoundedSelfTestKillsDescendants; runs only in its child process")
	}
	runBoundedSelfTest(t, 2*time.Second, script)
}

func TestRunBoundedSelfTestKillsDescendants(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "sleep.pid")
	script := filepath.Join(dir, "hang.sh")
	body := "sleep 600 &\necho $! > '" + pidFile + "'\nwait\n"
	if err := os.WriteFile(script, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	// The child gets its own process group and this test kills that group after outer, so a red run
	// (the bound not holding) costs outer, not the 600 s sleep, and leaves nothing behind.
	const outer = 30 * time.Second
	child := exec.Command(os.Args[0], "-test.run", "^TestRunBoundedSelfTestProbe$", "-test.v", "-test.timeout", "5m") //nolint:gosec // this test binary
	child.Env = append(os.Environ(), boundProbeEnv+"="+script)
	child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var out strings.Builder
	child.Stdout = &out
	child.Stderr = &out
	start := time.Now()
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	timer := time.AfterFunc(outer, func() { _ = syscall.Kill(-child.Process.Pid, syscall.SIGKILL) })
	err := child.Wait()
	timer.Stop()
	elapsed := time.Since(start)

	if elapsed >= outer {
		t.Fatalf("a 2s bound did not stop a script whose child keeps the output pipe open: still running after %s (killed from outside)\n%s", elapsed.Round(time.Second), out.String())
	}
	if _, ok := errors.AsType[*exec.ExitError](err); !ok {
		t.Fatalf("the probe must fail on the bound, got err=%v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "did not finish within 2s") {
		t.Fatalf("the probe failed, but not on the bound:\n%s", out.String())
	}

	// the background sleep was killed with the group, not left running.
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("the script did not record its child pid: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for syscall.Kill(pid, 0) == nil {
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("the script's child (pid %d) is still running after the bound", pid)
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("bound held: child stopped after %s, its descendant is gone", elapsed.Round(100*time.Millisecond))
}
