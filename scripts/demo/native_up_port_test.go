package demo_test

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// DEMO-CHECK-DEC-1 item 2: a second native-up.sh on a port another demo already holds used to
// print "server healthy (pid N)" (the OTHER demo answered /health) and then bootstrap against
// that server. These tests start a stand-in "first demo" (a listener that answers /health, with
// its own state dir) and run the REAL native-up.sh against the same port. The script must exit
// non-zero before building or writing anything, say who holds the port, and leave the first
// demo's state alone.

// freePort returns a loopback port nothing listens on right now.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

// holdPort starts a /health server on a free loopback port and returns the port.
func holdPort(t *testing.T) int {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	_, p, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// firstDemoState writes the files a running first demo owns and returns their contents.
func firstDemoState(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{
		"state.env":  "DEMO_URL='http://127.0.0.1:1'\n",
		"server.pid": "1\n", // not a process of the second run's: the pid file of the first demo
		"keyorix.db": "first-demo-data",
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func assertFirstDemoUntouched(t *testing.T, dir string, want map[string]string) {
	t.Helper()
	for name, body := range want {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(got) != body {
			t.Errorf("the first demo's %s changed or vanished (err %v, got %q, want %q)", name, err, got, body)
		}
	}
}

func TestNativeUp_PortHeldByAnotherDemoFailsAndLeavesItsStateAlone(t *testing.T) {
	e := newNativeEnv(t)
	port := holdPort(t)
	first := filepath.Join(t.TempDir(), "first-demo")
	state := firstDemoState(t, first)
	second := filepath.Join(t.TempDir(), "second-demo")

	out, code := e.run(t, []string{"KEYORIX_DEMO_PORT=" + strconv.Itoa(port), "KEYORIX_DEMO_DIR=" + second})
	if code == 0 {
		t.Fatalf("a second demo on a held port must exit non-zero, got 0:\n%s", out)
	}
	for _, want := range []string{"port " + strconv.Itoa(port), "already in use", "KEYORIX_DEMO_PORT", "Nothing was started"} {
		if !strings.Contains(out, want) {
			t.Errorf("message must contain %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "server healthy") || strings.Contains(out, "already initialised") {
		t.Errorf("the second run must not report the other demo's server as its own:\n%s", out)
	}
	if _, err := os.Stat(second); err == nil {
		t.Errorf("the second run created %s before checking the port", second)
	}
	if got := e.calls(t); len(got) > 0 && got[0] != "" {
		t.Errorf("the second run built something before checking the port: %v", got)
	}
	assertFirstDemoUntouched(t, first, state)
}

// The same demo directory with state present but no live server of ours: another server answers
// /health on the port. That is not "already running and seeded".
func TestNativeUp_StateWithDeadPidAndForeignServerIsNotReprintedAsRunning(t *testing.T) {
	e := newNativeEnv(t)
	port := holdPort(t)
	dir := filepath.Join(t.TempDir(), "demo")
	state := firstDemoState(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "server.pid"), []byte("2147483646\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	state["server.pid"] = "2147483646\n"

	out, code := e.run(t, []string{"KEYORIX_DEMO_PORT=" + strconv.Itoa(port), "KEYORIX_DEMO_DIR=" + dir})
	if code == 0 || strings.Contains(out, "already running and seeded") || !strings.Contains(out, "already in use") {
		t.Fatalf("a foreign server on the port must not pass for this demo, exit %d:\n%s", code, out)
	}
	assertFirstDemoUntouched(t, dir, state)
}

// --build-only starts nothing, so a held port is irrelevant to it.
func TestNativeUp_BuildOnlyIgnoresAHeldPort(t *testing.T) {
	e := newNativeEnv(t)
	port := holdPort(t)
	out, code := e.run(t, []string{"KEYORIX_DEMO_PORT=" + strconv.Itoa(port)}, "--build-only")
	if code != 0 {
		t.Fatalf("--build-only must not care about the port, exit %d:\n%s", code, out)
	}
}
