package main

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
)

// `keyorix-server version` is not a subcommand: it used to boot a whole server
// and fail on its first dependency (PILOT-WALK-6 F11). It must exit 2 with a
// usage message before reading any config, while --version, -version and
// `admin version` keep working and -h lists --version.
func TestBuiltBinaryRejectsUnknownPositionalArguments(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the server binary")
	}
	bin := buildServerBinary(t)
	run := func(args ...string) (string, int) {
		cmd := exec.Command(bin, args...)
		cmd.Dir = t.TempDir() // no keyorix.yaml here
		cmd.Env = []string{"PATH=" + t.TempDir()}
		out, err := cmd.CombinedOutput()
		if err == nil {
			return string(out), 0
		}
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			return string(out), ee.ExitCode()
		}
		t.Fatalf("%v: %v", args, err)
		return "", -1
	}

	for _, args := range [][]string{{"version"}, {"status"}, {"--passphrase-stdin", "version"}} {
		out, code := run(args...)
		if code != 2 {
			t.Errorf("%v: exit %d, want 2:\n%s", args, code, out)
		}
		if !strings.Contains(out, "unknown command") || !strings.Contains(out, "Usage:") {
			t.Errorf("%v: want an unknown-command message and the usage:\n%s", args, out)
		}
	}

	for _, args := range [][]string{{"--version"}, {"-version"}, {"admin", "version"}} {
		out, code := run(args...)
		if code != 0 || !strings.Contains(out, "commit:") {
			t.Errorf("%v: exit %d, want 0 and the build info:\n%s", args, code, out)
		}
	}

	out, _ := run("-h")
	if !strings.Contains(out, "keyorix-server --version") || !strings.Contains(out, "keyorix-server admin <command>") {
		t.Errorf("-h must list --version and admin:\n%s", out)
	}
}
