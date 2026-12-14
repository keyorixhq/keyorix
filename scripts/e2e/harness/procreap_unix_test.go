//go:build e2e && unix

package harness

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// startSleeper starts a process whose pid the test can hand to the reaper as a recorded group.
func startSleeper(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("sleep", "300")
	setNewProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd
}

// deadPID returns the pid of a process that has exited and been reaped.
func deadPID(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	return cmd.Process.Pid
}

func TestReapStaleProcessGroups_TrustsAPidOnlyWithItsStartTime(t *testing.T) {
	registry := privateTempDir(t)
	t.Setenv(registryEnv, registry)

	live := startSleeper(t) // a live owner of someone else's pid
	start, ok := processStart(live.Process.Pid)
	if !ok {
		t.Skip("no process start time on this OS: nothing to verify")
	}
	owner := deadPID(t)

	writeRegistry := func(name, groupStart string) string {
		path := filepath.Join(registry, name)
		line := "owner\t" + strconv.Itoa(owner) + "\t1.1\ngroup\t" + strconv.Itoa(live.Process.Pid) + "\t" + groupStart + "\n"
		if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	// Recycled pid: the dead owner recorded a different start time for this group id, so the
	// live process now holding the pid must survive.
	stale := writeRegistry("1.tsv", start+"0")
	reapStaleProcessGroups()
	if !pidExists(live.Process.Pid) {
		t.Fatal("reaper killed a live process whose start time differs from the record (recycled pid)")
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale registry file was not removed (stat err = %v)", err)
	}

	// Matching start time: it is the recorded process, and its owner is dead.
	writeRegistry("2.tsv", start)
	reapStaleProcessGroups()
	done := make(chan struct{})
	go func() { _ = live.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(orphanDeadline):
		t.Fatal("reaper did not kill the recorded group of a dead owner")
	}
}

func TestReapStaleProcessGroups_LeavesALiveOwnersGroups(t *testing.T) {
	registry := privateTempDir(t)
	t.Setenv(registryEnv, registry)

	owner := startSleeper(t) // stands in for a live sibling harness process
	group := startSleeper(t)
	ownerStart, _ := processStart(owner.Process.Pid)
	groupStart, _ := processStart(group.Process.Pid)
	line := "owner\t" + strconv.Itoa(owner.Process.Pid) + "\t" + ownerStart + "\ngroup\t" + strconv.Itoa(group.Process.Pid) + "\t" + groupStart + "\n"
	if err := os.WriteFile(filepath.Join(registry, "3.tsv"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}

	reapStaleProcessGroups()

	if !pidExists(group.Process.Pid) {
		t.Fatal("reaper killed a group whose owner is alive")
	}
	if _, err := os.Stat(filepath.Join(registry, "3.tsv")); err != nil {
		t.Fatalf("a live owner's registry file must be kept: %v", err)
	}
}

// A fuzz coordinator whose worker was SIGKILLed exits without starting a replacement worker,
// so ReapOrphanedServers (called from TestMain after m.Run) must do the reaping on its own.
func TestReapOrphanedServers_CoordinatorExit(t *testing.T) {
	registry := privateTempDir(t)
	victim := startFakeWorker(t, registry, fakeServerBinary(t))
	if err := victim.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = victim.cmd.Wait()

	t.Setenv(registryEnv, registry)
	ReapOrphanedServers()

	assertDiesWithin(t, orphanDeadline, "orphaned server", victim.server)
	assertDiesWithin(t, orphanDeadline, "orphaned server's child", victim.grandchild)
}
