//go:build e2e && unix

package harness

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// earlyExitChildEnv makes this test binary, re-executed by
// TestWaitHealthy_ConfigRefusalIsNotAPortRace, run WaitHealthy against the
// refusing child: WaitHealthy fails its t, so it is driven in a process of
// its own and judged by its output.
const earlyExitChildEnv = "KEYORIX_E2E_EARLY_EXIT_CHILD"

const earlyExitRefusal = "Configuration is invalid: server.http.port must be between 1 and 65535"

// TestWaitHealthy_ConfigRefusalIsNotAPortRace (AUDIT-TEST-TAILS-1 item 3): a
// child that refuses its config and exits at once used to be rebooted on a
// new port five times, and the failure said "lost the free-port race 5 times
// in a row" above a dump of the whole log. WaitHealthy must
// fail on the first attempt, naming the exit status and quoting the last
// 20 lines of the child's output, where the refusal is. The child is a shell
// script, so no server build is needed. Names only what exists on main, so
// redproof can run it against the pre-fix harness.
func TestWaitHealthy_ConfigRefusalIsNotAPortRace(t *testing.T) {
	if os.Getenv(earlyExitChildEnv) == "1" {
		waitHealthyOnRefusingChild(t)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run", "^TestWaitHealthy_ConfigRefusalIsNotAPortRace$", "-test.count=1") // #nosec G204 -- this test binary re-executing itself
	cmd.Env = append(os.Environ(), earlyExitChildEnv+"=1", registryEnv+"="+t.TempDir())
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("WaitHealthy did not fail for a child that exited with a config error:\n%s", out)
	}
	msg := string(out)
	for _, want := range []string{earlyExitRefusal, "exit status 1", "not a free-port race", "boot line 7", "boot line 25"} {
		if !strings.Contains(msg, want) {
			t.Errorf("WaitHealthy's failure lacks %q:\n%s", want, msg)
		}
	}
	for _, notWant := range []string{"lost the free-port race", "retrying on a new port", "boot line 6\n"} {
		if strings.Contains(msg, notWant) {
			t.Errorf("WaitHealthy's failure has %q (want no retry and only the last 20 lines):\n%s", notWant, msg)
		}
	}
}

// waitHealthyOnRefusingChild starts a child that prints 25 lines, then the
// config refusal on stderr, and exits 1; then runs WaitHealthy on it. dir
// holds a keyorix.yaml so a retry, if WaitHealthy wrongly made one, would get
// as far as booting the child again and reporting a port race.
func waitHealthyOnRefusingChild(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "keyorix.yaml"), []byte("server:\n  http:\n    port: \"1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "refuse-config.sh")
	body := "#!/bin/sh\n" +
		"i=1; while [ $i -le 25 ]; do echo \"boot line $i\"; i=$((i+1)); done\n" +
		"echo '" + earlyExitRefusal + "' >&2\n" +
		"exit 1\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil { // #nosec G306 -- test-owned executable in t.TempDir
		t.Fatal(err)
	}
	s := &Server{
		T: t, Dir: dir, ConfigPath: "./keyorix.yaml", BaseURL: "http://127.0.0.1:" + FreeTCPPort(t),
		Binary: script, LogPath: filepath.Join(dir, "e2e-server-refuse.log"),
		Backend: DBBackend{Name: "config-refusal"},
	}
	StartBackgroundProcess(t, s, nil)
	t.Cleanup(s.Close)
	WaitHealthy(t, s)
}
