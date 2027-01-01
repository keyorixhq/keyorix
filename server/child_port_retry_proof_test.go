package main

// child_port_retry_proof_test.go: the retry of child_port_retry_test.go against
// the real server binary and the gap child_port_gap_test.go reproduces.

import (
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestBootRetryingBind_MovesToAFreePortWhenThePickedOneIsTaken: the port the
// config holds is taken before the child starts; the first attempt fails on the
// bind, the helper moves the config to a fresh port, the second attempt serves.
func TestBootRetryingBind_MovesToAFreePortWhenThePickedOneIsTaken(t *testing.T) {
	bin, dir, env := childPortInstall(t)

	taken := freeTCPPort(t)
	thief, err := net.Listen("tcp", "127.0.0.1:"+taken)
	if err != nil {
		t.Fatalf("the test's stand-in for another process could not take port %s: %v", taken, err)
	}
	defer func() { _ = thief.Close() }()
	setConfigPort(t, filepath.Join(dir, "keyorix.yaml"), taken)

	attempts := 0
	port, bound := bootRetryingBind(t, dir, func() (string, bool) {
		attempts++
		logPath := filepath.Join(dir, "server.log")
		logf, err := os.Create(logPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = logf.Close() }()
		cmd := exec.Command(bin) //nolint:gosec // this suite's own binary
		cmd.Dir, cmd.Env = dir, append(append([]string{}, env...), "KEYORIX_CONFIG_PATH=./keyorix.yaml")
		cmd.Stdout, cmd.Stderr = logf, logf
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		exited := make(chan struct{})
		go func() { _ = cmd.Wait(); close(exited) }()
		t.Cleanup(func() { _ = cmd.Process.Kill(); <-exited })
		log, ok := awaitBound(logPath, 0, exited, childBindWait)
		if !ok {
			_ = cmd.Process.Kill()
			<-exited
		}
		return log, ok
	})
	if !bound {
		t.Fatal("the child never bound")
	}
	if attempts != 2 {
		t.Errorf("boot attempts = %d, want 2 (one refused by the taken port, one served)", attempts)
	}
	if port == taken {
		t.Fatalf("the config still holds the taken port %s", taken)
	}
	resp, err := http.Get("http://127.0.0.1:" + port + "/health") //nolint:gosec,noctx // loopback test URL
	if err != nil {
		t.Fatalf("the child does not serve on the port the helper returned: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/health on the new port: status %d", resp.StatusCode)
	}
}

// TestBootRetryingBind_OtherFailureIsNotRetried: a child that fails for a reason
// other than the bind is reported once, not started again.
func TestBootRetryingBind_OtherFailureIsNotRetried(t *testing.T) {
	_, dir, _ := childPortInstall(t)
	attempts := 0
	_, bound := bootRetryingBind(t, dir, func() (string, bool) {
		attempts++
		return "keyorix-server: no master passphrase available", false
	})
	if bound || attempts != 1 {
		t.Fatalf("bound=%v attempts=%d, want bound=false attempts=1", bound, attempts)
	}
}

func TestAwaitBound_Verdicts(t *testing.T) {
	write := func(s string) string {
		p := filepath.Join(t.TempDir(), "log")
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	exited := make(chan struct{})
	close(exited)

	if _, ok := awaitBound(write("2027/01/01 HTTP server listening on http://127.0.0.1:1\n"), 0, nil, time.Second); !ok {
		t.Error("a logged listener line is not bound")
	}
	log, ok := awaitBound(write("HTTP server failed to start: failed to bind HTTP listener: listen tcp: bind: address already in use\n"), 0, nil, time.Second)
	if ok || !logShowsBindFailure(log) {
		t.Errorf("a bind failure: ok=%v bindFailure=%v", ok, logShowsBindFailure(log))
	}
	if log, ok := awaitBound(write("refused: no passphrase\n"), 0, exited, time.Second); ok || logShowsBindFailure(log) {
		t.Errorf("an exit without a bind line: ok=%v bindFailure=%v", ok, logShowsBindFailure(log))
	}
	// An appended log holds earlier incarnations: only what came after from counts.
	old := "HTTP server listening on http://127.0.0.1:1\n"
	if _, ok := awaitBound(write(old+"refused\n"), int64(len(old)), exited, time.Second); ok {
		t.Error("the listener line of an earlier incarnation was taken for this one")
	}
	if log, ok := awaitBound(write("still starting\n"), 0, nil, 100*time.Millisecond); ok || strings.Contains(log, "listening") {
		t.Errorf("a timeout is not bound: ok=%v", ok)
	}
}
