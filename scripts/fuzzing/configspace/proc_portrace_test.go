package configspace

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The stand-in server is this test binary run again (CONFIGSPACE_FAKE_SERVER=1, set by a
// wrapper script because RunProc gives the child a minimal environment): it binds the
// server.http.port of the rendered keyorix.yaml like the real server does, logs the
// listening line, and says "address already in use" when the port is taken.
const fakeServerEnv = "CONFIGSPACE_FAKE_SERVER"

var fakePortRe = regexp.MustCompile(`port: "?(\d+)"?`)

func init() {
	if os.Getenv(fakeServerEnv) == "" {
		return
	}
	os.Exit(runFakeServer(os.Args[1:]))
}

func runFakeServer(args []string) int {
	if len(args) > 0 && args[0] == "admin" {
		return 0
	}
	raw, err := os.ReadFile(os.Getenv("KEYORIX_CONFIG_PATH"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 3
	}
	m := fakePortRe.FindSubmatch(raw)
	if m == nil {
		fmt.Fprintln(os.Stderr, "no port in keyorix.yaml")
		return 3
	}
	l, err := net.Listen("tcp", "127.0.0.1:"+string(m[1]))
	if err != nil {
		fmt.Fprintf(os.Stderr, "HTTP server failed: %v\n", err)
		return 1
	}
	defer func() { _ = l.Close() }()
	fmt.Printf("HTTP server listening on http://%s\n", l.Addr())
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM)
	<-sig
	fmt.Println("All servers shut down gracefully")
	return 0
}

// portRaceSetup returns a stand-in server, a case whose server.http.port is $PORT, and
// the list of pickPort calls. The first pick returns picks[0], and so on; later picks
// are real free ports.
func portRaceSetup(t *testing.T, picks []int) (bin string, c *Case, m *Model, tpl *Template, calls *int) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin = fakeServer(t, "portrace", fmt.Sprintf("%s=1 exec %q \"$@\"\n", fakeServerEnv, exe))
	n := 0
	old := pickPort
	t.Cleanup(func() { pickPort = old })
	pickPort = func() int {
		i := n
		n++
		if i < len(picks) {
			return picks[i]
		}
		return freePort()
	}
	m, tpl = toy(t), template(t)
	c = &Case{ID: "race", Kind: "targeted", RawYAML: map[string]any{"server.http.port": "$PORT"}}
	if err := c.Materialize(m, tpl, t.TempDir(), false); err != nil {
		t.Fatal(err)
	}
	return bin, c, m, tpl, &n
}

// occupiedPort holds a port open for the whole test, as the process that took the case's
// port between pick and bind does.
func occupiedPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l.Addr().(*net.TCPAddr).Port
}

// The port picked at render time is taken before the server binds it: RunProc alone
// reports a refusal (the bug: the case is judged on a port race), RunProcRetry renders
// the case again on new ports and the server starts.
func TestRunProcRetryRecoversWhenThePickedPortIsTakenBeforeTheServerBinds(t *testing.T) {
	busy := occupiedPort(t)
	bin, c, m, tpl, calls := portRaceSetup(t, []int{busy})

	first := RunProc(bin, c, true, false, 10*time.Second, 10*time.Second)
	if first.Started || !strings.Contains(first.Log, "address already in use") {
		t.Fatalf("control: the occupied port did not make the server fail to bind: %+v", first)
	}
	if !lostBindRace(first) {
		t.Fatalf("lostBindRace did not recognise the race: %+v", first)
	}

	repicks := 0
	res := RunProcRetry(bin, c, func() error { repicks++; return c.Repick(m, tpl) }, true, false, 10*time.Second, 10*time.Second)
	if !res.Started || res.Exit != 0 || !res.Graceful {
		t.Fatalf("RunProcRetry result = %+v", res)
	}
	if repicks != 1 {
		t.Errorf("repicks = %d, want 1", repicks)
	}
	if c.Ports[0] == busy {
		t.Errorf("case still has the taken port %d", busy)
	}
	if v, _ := GetPath(c.Doc, "server.http.port"); v != strconv.Itoa(c.Ports[0]) {
		t.Errorf("rendered port = %v, want the new first port %d", v, c.Ports[0])
	}
	raw, err := os.ReadFile(filepath.Join(c.Dir, "keyorix.yaml"))
	if err != nil || !strings.Contains(string(raw), strconv.Itoa(c.Ports[0])) {
		t.Errorf("keyorix.yaml on disk does not carry the new port %d: %v\n%s", c.Ports[0], err, raw)
	}
	if *calls != 4 {
		t.Errorf("pickPort calls = %d, want 4 (two ports for Materialize, two for the one repick)", *calls)
	}
}

// A port that stays taken does not loop: maxProcAttempts runs, then the result of the
// last one comes back unchanged.
func TestRunProcRetryIsBounded(t *testing.T) {
	busy := occupiedPort(t)
	picks := make([]int, 40)
	for i := range picks {
		picks[i] = busy
	}
	bin, c, m, tpl, _ := portRaceSetup(t, picks)
	repicks := 0
	res := RunProcRetry(bin, c, func() error { repicks++; return c.Repick(m, tpl) }, true, false, 10*time.Second, 10*time.Second)
	if res.Started || !lostBindRace(res) {
		t.Fatalf("result = %+v, want the lost race returned after the bound", res)
	}
	if repicks != maxProcAttempts-1 {
		t.Errorf("repicks = %d, want %d", repicks, maxProcAttempts-1)
	}
}

// Only "address already in use" is retried: a refusal is returned on the first run.
func TestRunProcRetryDoesNotRetryOtherFailures(t *testing.T) {
	bin := fakeServer(t, "refuse", "echo 'invalid configuration: refused' >&2\nexit 2\n")
	repicks := 0
	res := RunProcRetry(bin, procCase(t), func() error { repicks++; return nil }, true, false, 5*time.Second, 5*time.Second)
	if res.Exit != 2 || repicks != 0 {
		t.Fatalf("exit = %d repicks = %d, want the refusal returned with no retry", res.Exit, repicks)
	}
}

func TestLostBindRace(t *testing.T) {
	inUse := "listen tcp 127.0.0.1:41234: bind: address already in use"
	for name, tc := range map[string]struct {
		res  ProcResult
		want bool
	}{
		"exit 1 with the bind error":     {ProcResult{Exit: 1, Log: inUse}, true},
		"windows wording":                {ProcResult{Exit: 1, Log: "Only one usage of each socket address is normally permitted"}, true},
		"refusal without the bind error": {ProcResult{Exit: 2, Log: "invalid configuration: refused"}, false},
		"started":                        {ProcResult{Started: true, Exit: 1, Log: inUse}, false},
		"killed on timeout":              {ProcResult{TimedOut: true, Exit: -1, Log: inUse}, false},
		"crash signal":                   {ProcResult{Signal: "segmentation fault", Exit: -1, Log: inUse}, false},
		"clean exit":                     {ProcResult{Exit: 0, Log: inUse}, false},
	} {
		if got := lostBindRace(tc.res); got != tc.want {
			t.Errorf("%s: lostBindRace = %v, want %v", name, got, tc.want)
		}
	}
}
