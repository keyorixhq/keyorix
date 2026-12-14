//go:build e2e && unix

package harness

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The fake worker stands in for a fuzz worker: a test binary that starts a "server" through
// startProcess, the way mp1's StartCluster does. The tests SIGKILL it, which is what an OOM
// kill or `kill -9` does, and assert that the server and the child it forked do not outlive
// the next worker. Real servers are not needed: the defect is in how the harness starts and
// tracks processes, not in what they run.

const (
	envFakeDir    = "KEYORIX_E2E_FAKE_WORKER_DIR"
	envFakeBinary = "KEYORIX_E2E_FAKE_WORKER_BINARY"
	envGrandchild = "KEYORIX_E2E_FAKE_GRANDCHILD_FILE"

	// Spelled out, not registryEnv: this file only uses names that exist on main, so the red
	// proof against main is an assertion failure, not a compile error.
	fakeRegistryEnv = "KEYORIX_E2E_PROC_REGISTRY"

	orphanDeadline = 10 * time.Second
)

// TestHelperFakeWorker is the body of the fake worker; a no-op unless the tests below
// re-execute this binary with envFakeDir set.
func TestHelperFakeWorker(t *testing.T) {
	dir := os.Getenv(envFakeDir)
	if dir == "" {
		t.Skip("helper process, started by the orphan tests")
	}
	s := &Server{
		T: t, Dir: dir, Binary: os.Getenv(envFakeBinary),
		LogPath: filepath.Join(dir, "server.log"),
		Backend: DBBackend{Name: "fake"},
	}
	s.bootEnv = []string{envGrandchild + "=" + filepath.Join(dir, "grandchild.pid")}
	startProcess(t, s)
	writePIDFile(t, filepath.Join(dir, "child.pid"), s.Cmd.Process.Pid)
	time.Sleep(time.Minute) // the parent kills this process long before
}

func writePIDFile(t *testing.T, path string, pid int) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.Itoa(pid)), 0o600); err != nil {
		t.Fatalf("write %s: %v", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatalf("rename %s: %v", tmp, err)
	}
}

// fakeServerBinary is a /bin/sh "server" that forks a long-lived child of its own, so that
// killing the leader alone is visibly not enough.
func fakeServerBinary(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fake-server.sh")
	script := "#!/bin/sh\nsleep 300 &\necho $! > \"$" + envGrandchild + "\"\nwait\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil { // #nosec G306 -- test script must be executable
		t.Fatal(err)
	}
	return path
}

type fakeWorker struct {
	cmd        *exec.Cmd
	server     int // the "server" the worker started
	grandchild int // what the server forked
}

// startFakeWorker re-executes this test binary as a fake worker sharing registry, and waits
// until it has started its server.
func startFakeWorker(t *testing.T, registry, binary string) *fakeWorker {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(registry, 0o700); err != nil { // t.TempDir is 0755; the harness only trusts a private registry
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperFakeWorker$", "-test.timeout=2m") // #nosec G204 -- re-executes this test binary
	cmd.Env = append(os.Environ(), envFakeDir+"="+dir, envFakeBinary+"="+binary, fakeRegistryEnv+"="+registry)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start fake worker: %v", err)
	}
	w := &fakeWorker{cmd: cmd}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		// A worker that was killed cannot clean up after itself; do it for the test, so a red
		// run does not leave processes behind.
		for _, pid := range []int{w.server, w.grandchild} {
			if pid > 1 {
				_ = syscall.Kill(-pid, syscall.SIGKILL)
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})
	waitFor(t, 30*time.Second, "fake worker to start its server", func() bool {
		w.server = readPID(filepath.Join(dir, "child.pid"))
		w.grandchild = readPID(filepath.Join(dir, "grandchild.pid"))
		return w.server > 1 && w.grandchild > 1
	})
	return w
}

func procAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}

func readPID(path string) int {
	raw, err := os.ReadFile(path) // #nosec G304 -- test temp dir
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
	return pid
}

func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s", d, what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func assertDiesWithin(t *testing.T, d time.Duration, what string, pid int) {
	t.Helper()
	deadline := time.Now().Add(d)
	for procAlive(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("%s (pid %d) is still running %s after its owner was killed: orphaned", what, pid, d)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestOrphanedServers_ReapedByNextWorker(t *testing.T) {
	registry := t.TempDir()
	binary := fakeServerBinary(t)

	victim := startFakeWorker(t, registry, binary)
	sibling := startFakeWorker(t, registry, binary) // alive throughout, like a parallel fuzz worker

	if err := victim.cmd.Process.Kill(); err != nil { // SIGKILL: no teardown runs
		t.Fatal(err)
	}
	_ = victim.cmd.Wait()
	// The defect itself: the victim's server and its child outlive it.
	if !procAlive(victim.server) || !procAlive(victim.grandchild) {
		t.Fatalf("precondition: the server (alive=%v) and its child (alive=%v) should outlive a SIGKILLed worker",
			procAlive(victim.server), procAlive(victim.grandchild))
	}

	startFakeWorker(t, registry, binary) // the replacement worker starts its own server

	assertDiesWithin(t, orphanDeadline, "orphaned server", victim.server)
	assertDiesWithin(t, orphanDeadline, "orphaned server's child", victim.grandchild)
	if !procAlive(sibling.server) || !procAlive(sibling.grandchild) {
		t.Fatalf("the live sibling worker's server (alive=%v) or its child (alive=%v) was killed by the reaper",
			procAlive(sibling.server), procAlive(sibling.grandchild))
	}
}

func TestOrphanedServers_DieWithTerminalSignal(t *testing.T) {
	w := startFakeWorker(t, t.TempDir(), fakeServerBinary(t))
	if err := w.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	assertDiesWithin(t, orphanDeadline, "server of a SIGTERMed worker", w.server)
	assertDiesWithin(t, orphanDeadline, "child of that server", w.grandchild)
	_ = w.cmd.Wait()
	ws, ok := w.cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !ok || !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
		t.Fatalf("worker exit status = %v, want death by SIGTERM (signal handler must re-deliver the signal)", w.cmd.ProcessState)
	}
}
