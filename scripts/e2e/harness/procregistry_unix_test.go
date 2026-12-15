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

// killedSoon reports whether cmd (a sleeper) is reaped as dead within a short grace period. A
// killed child stays a zombie until waited for, so pidExists cannot tell.
func killedSoon(cmd *exec.Cmd) bool {
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(time.Second):
		return false
	}
}

// privateTempDir is t.TempDir() closed to group and others, as the harness requires of its
// registry directory (t.TempDir itself is 0755).
func privateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// withFreshRegistryFile lets a test call openRegistryLocked as if this process had not opened its
// registry file yet, and restores the real state afterwards.
func withFreshRegistryFile(t *testing.T) {
	t.Helper()
	regMu.Lock()
	saved := regFile
	regFile = nil
	regMu.Unlock()
	t.Cleanup(func() {
		regMu.Lock()
		if regFile != nil {
			_ = regFile.Close()
		}
		regFile = saved
		regMu.Unlock()
	})
}

func openRegistry() error {
	regMu.Lock()
	defer regMu.Unlock()
	return openRegistryLocked()
}

func TestProcessRegistry_DoesNotFollowSymlink(t *testing.T) {
	registry := privateTempDir(t)
	t.Setenv(registryEnv, registry)
	withFreshRegistryFile(t)

	sentinel := filepath.Join(t.TempDir(), "precious")
	const precious = "PRECIOUS USER DATA\n"
	if err := os.WriteFile(sentinel, []byte(precious), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sentinel, filepath.Join(registry, strconv.Itoa(os.Getpid())+".tsv")); err != nil {
		t.Fatal(err)
	}

	if err := openRegistry(); err == nil {
		t.Fatal("openRegistryLocked followed a planted symlink and reported success")
	}
	got, err := os.ReadFile(sentinel)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != precious {
		t.Fatalf("the symlink target was clobbered: %q", got)
	}
}

func TestProcessRegistry_RefusesWorldWritableDir(t *testing.T) {
	registry := privateTempDir(t)
	t.Setenv(registryEnv, registry)
	withFreshRegistryFile(t)

	live := startSleeper(t)
	start, ok := processStart(live.Process.Pid)
	if !ok {
		t.Skip("no process start time on this OS: the reaper would never kill on a guess")
	}
	// A dead owner whose record names a live group with a matching start time: in a private
	// directory the reaper kills it (see TestReapStaleProcessGroups_TrustsAPidOnlyWithItsStartTime).
	planted := filepath.Join(registry, "1.tsv")
	rec := "owner\t" + strconv.Itoa(deadPID(t)) + "\t1.1\ngroup\t" + strconv.Itoa(live.Process.Pid) + "\t" + start + "\n"
	if err := os.WriteFile(planted, []byte(rec), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(registry, 0o777); err != nil { // #nosec G302 -- the point of the test
		t.Fatal(err)
	}

	reapStaleProcessGroups()
	if killedSoon(live) {
		t.Fatal("reaper acted on a registry directory that other users can write to")
	}
	if _, err := os.Stat(planted); err != nil {
		t.Fatalf("reaper touched a file in an untrusted registry directory: %v", err)
	}
	if err := openRegistry(); err == nil {
		t.Fatal("openRegistryLocked accepted a world-writable registry directory")
	}
}

func TestProcessRegistry_ReaperSkipsSymlinkedEntry(t *testing.T) {
	registry := privateTempDir(t)
	t.Setenv(registryEnv, registry)

	live := startSleeper(t)
	start, ok := processStart(live.Process.Pid)
	if !ok {
		t.Skip("no process start time on this OS: the reaper would never kill on a guess")
	}
	real := filepath.Join(t.TempDir(), "real.tsv")
	rec := "owner\t" + strconv.Itoa(deadPID(t)) + "\t1.1\ngroup\t" + strconv.Itoa(live.Process.Pid) + "\t" + start + "\n"
	if err := os.WriteFile(real, []byte(rec), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(registry, "1.tsv")); err != nil {
		t.Fatal(err)
	}

	reapStaleProcessGroups()
	if killedSoon(live) {
		t.Fatal("reaper followed a symlinked registry entry")
	}
}

func TestOwnsGroup_RejectsARecycledPid(t *testing.T) {
	live := startSleeper(t)
	start, ok := processStart(live.Process.Pid)
	if !ok {
		t.Skip("no process start time on this OS")
	}
	if !ownsGroup(live.Process.Pid, start) {
		t.Fatal("ownsGroup rejected the process it recorded")
	}
	if ownsGroup(live.Process.Pid, start+"0") {
		t.Fatal("ownsGroup accepted a pid whose start time differs from the record (recycled pid)")
	}
}
