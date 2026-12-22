package configspace

import (
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A server that exits on SIGTERM must be reported with its real exit status even when a
// child it left behind keeps the output pipe open (the child here outlives the test
// window, so a RunProc that waits for the pipe reports a stop timeout instead).
func TestRunProcExitedServerIsNotTimedOutWhenAChildHoldsThePipe(t *testing.T) {
	bin := fakeServer(t, "orphan", `if [ "$1" = "admin" ]; then echo "admin ok $*"; exit 0; fi
trap 'echo "All servers shut down gracefully"; exit 0' TERM
sleep 25 &
echo "child pid $!"
echo "HTTP server listening on http://127.0.0.1:1"
wait
`)
	start := time.Now()
	res := RunProc(bin, procCase(t), true, false, 10*time.Second, 5*time.Second)
	if time.Since(start) > 15*time.Second {
		t.Errorf("RunProc waited %v for a child that holds the pipe", time.Since(start))
	}
	if !res.Started || res.TimedOut || !res.ShutdownOK || !res.Graceful || res.Exit != 0 {
		t.Fatalf("result = %+v", res)
	}
	var childPid int
	for l := range strings.SplitSeq(res.Log, "\n") {
		if v, ok := strings.CutPrefix(l, "child pid "); ok {
			childPid, _ = strconv.Atoi(strings.TrimSpace(v))
		}
	}
	if childPid <= 0 {
		t.Fatalf("no child pid in log %q", res.Log)
	}
	// the left-over child must not outlive the case
	deadline := time.Now().Add(3 * time.Second)
	for syscall.Kill(childPid, 0) == nil && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if syscall.Kill(childPid, 0) == nil {
		_ = syscall.Kill(childPid, syscall.SIGKILL)
		t.Errorf("child %d of the stopped server is still running", childPid)
	}
}

// A server that ignores SIGTERM must still be reported as TimedOut and killed, together
// with the children in its process group.
func TestRunProcServerThatIgnoresSIGTERMIsTimedOut(t *testing.T) {
	bin := fakeServer(t, "stubborn", `if [ "$1" = "admin" ]; then exit 0; fi
trap '' TERM
echo "HTTP server listening on http://127.0.0.1:1"
while :; do sleep 1; done
`)
	start := time.Now()
	res := RunProc(bin, procCase(t), true, false, 10*time.Second, time.Second)
	if !res.Started || !res.TimedOut || res.ShutdownOK {
		t.Fatalf("result = %+v", res)
	}
	if time.Since(start) > 10*time.Second {
		t.Errorf("RunProc took %v to give up on a server that ignores SIGTERM", time.Since(start))
	}
}
