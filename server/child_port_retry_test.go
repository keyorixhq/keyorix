package main

// child_port_retry_test.go: the launch path for tests that start the real
// server binary on a port picked by freeTCPPort.
//
// freeTCPPort binds 127.0.0.1:0, closes the listener and returns the number.
// Between that close and the child's own bind any other test process on the
// runner can take the port (merge-queue run 53060914903: "HTTP server failed to
// start: failed to bind"). The gap cannot be closed from the parent, and a sleep
// only moves it. So the launch is retried instead: the child's own log is the
// verdict on its bind, and a bind failure moves the config to a fresh port and
// starts the child again.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	// childBindAttempts is how many times a child is started before the bind
	// failure of the last one fails the test.
	childBindAttempts = 3
	// childBindWait bounds how long one attempt may take to bind or fail.
	childBindWait = 60 * time.Second
	// childBoundMarker is the line server/http_server.go logs once the HTTP
	// listener is bound.
	childBoundMarker = "HTTP server listening on"
)

// logShowsBindFailure reports whether a child's output shows that its listener
// could not bind (server/http_server.go: "failed to bind HTTP listener", whose
// cause is the OS's "address already in use").
func logShowsBindFailure(log string) bool {
	return strings.Contains(log, "failed to bind") || strings.Contains(log, "address already in use")
}

// awaitBound waits for a server child, whose output goes to logPath, to report
// its bind. from is the log size when the child started (an appended log may
// hold earlier incarnations); exited, when not nil, is closed when the child
// exits. bound is true once the listener line is logged. bound is false when
// the log shows a bind failure, the child exited first, or within elapsed; log
// is the child's output since from, and logShowsBindFailure tells the first
// case from the others.
func awaitBound(logPath string, from int64, exited <-chan struct{}, within time.Duration) (log string, bound bool) {
	read := func() string {
		b, _ := os.ReadFile(logPath) //nolint:gosec // test-generated path
		if int64(len(b)) < from {
			return ""
		}
		return string(b[from:])
	}
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	deadline := time.NewTimer(within)
	defer deadline.Stop()
	for {
		log = read()
		if strings.Contains(log, childBoundMarker) {
			return log, true
		}
		if logShowsBindFailure(log) {
			return log, false
		}
		select {
		case <-exited:
			log = read()
			return log, strings.Contains(log, childBoundMarker)
		case <-deadline.C:
			return read(), false
		case <-tick.C:
		}
	}
}

// httpPortLine finds the HTTP listener's port in a generated or test config:
// the first `port:` line after `  http:` in the server block.
var httpPortLine = regexp.MustCompile(`(?ms)^  http:[^\n]*\n.*?^(    port: ")(\d+)(")`)

// configHTTPPort reads the HTTP port of the config in dir.
func configHTTPPort(t *testing.T, dir string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "keyorix.yaml")) //nolint:gosec // the test's own config
	if err != nil {
		t.Fatal(err)
	}
	m := httpPortLine.FindSubmatch(raw)
	if m == nil {
		t.Fatalf("%s has no `server.http.port` line to read", filepath.Join(dir, "keyorix.yaml"))
	}
	return string(m[2])
}

// bootRetryingBind runs boot, which must start the server child from the config
// in dir and return once the child has reported its bind (awaitBound), having
// stopped the child when it did not bind. When boot reports a bind failure the
// config is moved to a fresh free port and boot runs again, at most
// childBindAttempts times in all; the last attempt's log then fails the test.
//
// It returns the HTTP port the config has now, and whether the child bound. A
// child that did not bind for another reason (it exited on a refusal, or timed
// out) is not this helper's business: it returns bound=false at once and the
// caller reports it in its own words.
func bootRetryingBind(t *testing.T, dir string, boot func() (log string, bound bool)) (string, bool) {
	t.Helper()
	for attempt := 1; ; attempt++ {
		log, bound := boot()
		if bound || !logShowsBindFailure(log) {
			return configHTTPPort(t, dir), bound
		}
		old := configHTTPPort(t, dir)
		if attempt == childBindAttempts {
			t.Fatalf("the server could not bind its HTTP port in %d attempts (last port %s); last log:\n%s", childBindAttempts, old, log)
		}
		port := repinHTTPPort(t, dir, old)
		t.Logf("boot attempt %d of %d: HTTP port %s was taken before the server bound it; retrying on %s", attempt, childBindAttempts, old, port)
	}
}
