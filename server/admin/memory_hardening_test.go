package admin

// memory_hardening_test.go: every admin command runs with core dumps disabled,
// as the server does (F3 of the keys audit). main.go dispatches `admin` before
// its own hardening.ApplyMemoryHardening call, so before Execute called it a
// rotate, rotate-kek, migrate-provider, backup or restore holding the
// passphrase, the KEK and the DEK could crash into a core file.

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	coreDumpTestName = "TestAdminExecute_DisablesCoreDumps"
	coreDumpChildEnv = "KEYORIX_TEST_ADMIN_CORE_DUMP_CHILD"

	// coreDumpChildTimeout bounds the wait for the child (a hang detector, not a
	// speed limit); it counts from the test's wait, not from TestMain.
	coreDumpChildTimeout = 2 * time.Minute
)

// coreDumpChild is the process that runs TestAdminExecute_DisablesCoreDumps's
// body. Execute lowers RLIMIT_CORE to 0 for both limits, for the whole process,
// and an unprivileged process cannot raise a hard limit again; a child inherits
// its parent's limits. Once any earlier test of this binary has run Execute, no
// test in it, and no child it starts, can raise the soft limit above 0 to build
// the premise. So TestMain starts the child before the first test runs
// (startCoreDumpChild), with the limits the test binary was started with.
var coreDumpChild struct {
	cmd      *exec.Cmd
	out      bytes.Buffer
	late     bool // started from the test, after other tests may have run Execute
	waited   bool
	waitErr  error
	startErr error
}

// startCoreDumpChild starts the child when this run selects
// TestAdminExecute_DisablesCoreDumps. TestMain calls it before m.Run; it does
// nothing inside the child itself.
func startCoreDumpChild() {
	if os.Getenv(coreDumpChildEnv) != "" || !runSelectsTopLevel(coreDumpTestName) {
		return
	}
	c := &coreDumpChild
	// No CommandContext deadline here: it would start counting in TestMain, and a
	// package run can take many minutes before the test waits. Once the deadline
	// had passed, Wait returned context.DeadlineExceeded for a child that had
	// already exited 0. The timeout is applied in waitCoreDumpChild instead.
	c.cmd = exec.Command(os.Args[0], "-test.run=^"+coreDumpTestName+"$", "-test.count=1", "-test.v") // #nosec G204 -- re-runs this test binary
	c.cmd.Env = append(os.Environ(), coreDumpChildEnv+"=1")
	c.cmd.Stdout = &c.out
	c.cmd.Stderr = &c.out
	c.startErr = c.cmd.Start()
}

// waitCoreDumpChild waits for the child once and returns its result.
func waitCoreDumpChild() (string, error) {
	c := &coreDumpChild
	if c.startErr != nil {
		return "", fmt.Errorf("start the child: %w", c.startErr)
	}
	if !c.waited {
		c.waited = true
		done := make(chan error, 1)
		go func() { done <- c.cmd.Wait() }()
		select {
		case c.waitErr = <-done:
		case <-time.After(coreDumpChildTimeout):
			_ = c.cmd.Process.Kill()
			reapErr := <-done
			c.waitErr = fmt.Errorf("the child did not finish within %s (after kill: %v)", coreDumpChildTimeout, reapErr)
		}
	}
	return c.out.String(), c.waitErr
}

// reapCoreDumpChild stops a child that no test waited for (the run selected
// the test by name and then skipped or never reached it), so it does not
// outlive the test binary. TestMain calls it after m.Run.
func reapCoreDumpChild() {
	c := &coreDumpChild
	if c.cmd == nil || c.startErr != nil || c.waited {
		return
	}
	if err := c.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		fmt.Fprintf(os.Stderr, "%s: stop the unused child process %d: %v\n", coreDumpTestName, c.cmd.Process.Pid, err)
	}
	_, _ = waitCoreDumpChild() // killed on purpose: its exit status says nothing
}

// runSelectsTopLevel reports whether -test.run and -test.skip select the
// top-level test name. An unparseable pattern counts as selected: an unused
// child is only stopped again, a missing one would make the test start it late.
func runSelectsTopLevel(name string) bool {
	if !flag.Parsed() {
		flag.Parse()
	}
	if f := flag.Lookup("test.list"); f != nil && f.Value.String() != "" {
		return false
	}
	matches := func(flagName string) (set, match bool) {
		f := flag.Lookup(flagName)
		if f == nil || f.Value.String() == "" {
			return false, false
		}
		top, _, _ := strings.Cut(f.Value.String(), "/")
		ok, err := regexp.MatchString(top, name)
		return true, err != nil || ok
	}
	if set, match := matches("test.run"); set && !match {
		return false
	}
	if set, match := matches("test.skip"); set && match {
		return false
	}
	return true
}

// TestAdminExecute_DisablesCoreDumps: the real helper, through Execute, leaves
// RLIMIT_CORE at 0 for the process. The body runs in a child process started
// by TestMain (see coreDumpChild), so it runs in any package order instead of
// skipping after the first test that called Execute.
func TestAdminExecute_DisablesCoreDumps(t *testing.T) {
	if os.Getenv(coreDumpChildEnv) != "" {
		disablesCoreDumpsInThisProcess(t)
		return
	}
	if coreDumpChild.cmd == nil {
		// TestMain did not predict this run's selection: start it now. Its hard
		// limit is then whatever this process holds, which the child reports.
		startCoreDumpChild()
		coreDumpChild.late = true
		require.NotNil(t, coreDumpChild.cmd, "the child was not started for a run that selects %s", coreDumpTestName)
	}
	out, err := waitCoreDumpChild()
	if strings.Contains(out, "--- SKIP: "+coreDumpTestName) {
		t.Skipf("the child process skipped (started late, after other tests: %v):\n%s", coreDumpChild.late, out)
	}
	require.NoError(t, err, "child process:\n%s", out)
	require.Contains(t, out, "--- PASS: "+coreDumpTestName, "the child did not run the test:\n%s", out)
	require.Contains(t, out, "core dumps off after Execute", "the child did not reach the assertion:\n%s", out)
}

// disablesCoreDumpsInThisProcess is the test body, run in the child. There is
// no restore of the limits: Execute lowers the hard limit to 0, which this
// unprivileged process cannot raise again, and the process ends with the test.
func disablesCoreDumpsInThisProcess(t *testing.T) {
	var before syscall.Rlimit
	require.NoError(t, syscall.Getrlimit(syscall.RLIMIT_CORE, &before))
	// Raise the soft limit so the assertion cannot pass on the environment's
	// default. A hard limit of 0 here was set by the environment (or inherited
	// from a parent that had already run Execute): the premise cannot be built.
	if before.Max == 0 {
		t.Skip("RLIMIT_CORE hard limit is 0 when this process started (the environment, or a parent that already ran Execute); " +
			"TestAdminExecute_AppliesMemoryHardeningBeforeTheCommand and TestAdminExecute_HardeningSeamIsTheServerHelper cover the call")
	}
	raised := syscall.Rlimit{Cur: before.Max, Max: before.Max}
	require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_CORE, &raised))

	_ = captureStderr(t, func() {
		_, _ = captureStdout(t, func() error {
			_ = Execute([]string{"diagnose", "--config", "does-not-exist.yaml"})
			return nil
		})
	})
	var after syscall.Rlimit
	require.NoError(t, syscall.Getrlimit(syscall.RLIMIT_CORE, &after))
	require.Zero(t, after.Cur, "admin commands must run with core dumps disabled (RLIMIT_CORE soft limit 0)")
	require.Zero(t, after.Max, "admin commands must lower the RLIMIT_CORE hard limit too, so the command cannot raise it again")
	t.Logf("core dumps off after Execute: RLIMIT_CORE %d/%d -> %d/%d", raised.Cur, raised.Max, after.Cur, after.Max)
}
