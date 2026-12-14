//go:build e2e && unix

package harness

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fuzzFDHelperEnv = "KEYORIX_HARNESS_FUZZFD_HELPER"

// A `go test -fuzz` worker owns fds 3, 4 and 5 (the coordinator pipes and the memory file).
// A server it starts must not inherit them, or a worker killed mid-iteration leaves the
// coordinator waiting on a pipe the server still holds open (#5302). The test plays the
// coordinator: it re-runs this binary as a "worker" with three inherited fds and has the
// worker start a fake server through the real startProcess.
func TestStartProcess_DoesNotLeakFuzzWorkerFDs(t *testing.T) {
	r1, w1, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	r2, w2, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	mem, err := os.CreateTemp(t.TempDir(), "fuzz_mem")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, f := range []*os.File{r1, w1, r2, w2, mem} {
			_ = f.Close()
		}
	})

	cmd := exec.Command(os.Args[0], "-test.run=^TestFuzzWorkerFDHelper$", "-test.v")
	cmd.Env = append(os.Environ(), fuzzFDHelperEnv+"="+t.TempDir())
	cmd.ExtraFiles = []*os.File{r1, w2, mem} // 3, 4, 5 in the helper, as in a fuzz worker
	done := make(chan struct{})
	var out []byte
	go func() {
		out, err = cmd.CombinedOutput()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("helper worker did not finish in 60s")
	}
	if err != nil {
		t.Fatalf("a server started by a fuzz-worker-like process inherited its fds: %v\n%s", err, out)
	}
}

// TestFuzzWorkerFDHelper is the worker half of the test above; it does nothing in a normal run.
func TestFuzzWorkerFDHelper(t *testing.T) {
	dir := os.Getenv(fuzzFDHelperEnv)
	if dir == "" {
		t.Skip("helper for TestStartProcess_DoesNotLeakFuzzWorkerFDs")
	}
	for fd := 3; fd <= 5; fd++ { // the premise: this process really got the fuzz fds
		if _, err := os.NewFile(uintptr(fd), "probe").Stat(); err != nil {
			t.Fatalf("helper did not inherit fd %d (%v): the test would prove nothing", fd, err)
		}
	}
	bin := filepath.Join(dir, "fake-server.sh")
	script := "#!/bin/sh\nfor n in 3 4 5; do\n  if [ -e /dev/fd/$n ] || [ -L /dev/fd/$n ]; then echo \"leaked fd $n\"; fi\ndone\necho probe-done\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil { // #nosec G306 -- throwaway script in a test temp dir
		t.Fatal(err)
	}
	s := &Server{T: t, Dir: dir, Binary: bin, LogPath: filepath.Join(dir, "fake-server.log")}
	startProcess(t, s)
	select {
	case <-s.exited:
	case <-time.After(30 * time.Second):
		t.Fatal("fake server did not exit")
	}
	log, err := os.ReadFile(s.LogPath) // #nosec G304 -- test temp path
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), "probe-done") {
		t.Fatalf("fake server did not run its probe: %q", log)
	}
	if strings.Contains(string(log), "leaked") {
		t.Fatalf("started server inherited the fuzz worker's fds:\n%s", log)
	}
}
