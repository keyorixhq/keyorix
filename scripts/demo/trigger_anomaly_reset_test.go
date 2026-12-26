package demo_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// These tests run the REAL trigger-anomaly.sh `reset` against a stub `keyorix` and a stub
// `curl` (no server, no Docker). They pin the throwaway-account cleanup: the script must
// not pass flags the CLI removed (the stub refuses `--by` the way cli/cmd/user.go does,
// exit 2), and a failed delete must say why and tell "already gone" from "refused" instead
// of hiding the CLI's reason behind >/dev/null. They prove the script's decisions, not the
// CLI or the server: the live run is scripts/demo/native-up.sh + trigger-anomaly.sh reset.

// stubKeyorix answers `user list` with one throwaway account (unless STUB_NO_USER is set)
// and `user delete` like the real CLI: `--by` exits 2 with the removal message, STUB_REFUSE
// makes any other delete fail with a server-style reason, otherwise it succeeds. Every
// delete call is appended to $STUB_CALLS.
const stubKeyorix = `#!/usr/bin/env bash
case "$1 $2" in
  "user list")
    [ -n "${STUB_NO_USER:-}" ] || echo "7 anomaly-demo-1 anomaly-demo-1@keyorix.demo"
    exit 0 ;;
  "user delete")
    echo "$*" >> "$STUB_CALLS"
    case " $* " in
      *" --by "*) echo "Error: --by was removed in 0.98.0: delete --by from the command" >&2; exit 2 ;;
    esac
    if [ -n "${STUB_REFUSE:-}" ]; then echo "Error: delete user: 403 forbidden: not allowed" >&2; exit 1; fi
    echo "user deleted."
    exit 0 ;;
esac
echo "stub keyorix: unexpected call: $*" >&2
exit 3
`

// stubCurl answers every request with an empty anomaly list and HTTP 200, which is all the
// reset path asks of the server (profile check, open-anomaly list).
const stubCurl = "#!/bin/sh\nprintf '%s\\n200\\n' '{\"data\":{\"alerts\":[]}}'\n"

func runAnomalyReset(t *testing.T, extraEnv ...string) (out string, deleteCalls string) {
	t.Helper()
	root := t.TempDir()
	work := filepath.Join(root, "work")
	bin := t.TempDir()
	calls := filepath.Join(t.TempDir(), "calls")
	write := func(p, body string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"trigger-anomaly.sh", "scn-lib.sh", "lib.sh"} {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(root, "scripts", "demo", f), string(raw), 0o755)
	}
	write(filepath.Join(root, "bin", "keyorix"), stubKeyorix, 0o755)
	write(filepath.Join(root, "bin", "totpgen"), "#!/bin/sh\n", 0o755)
	write(filepath.Join(bin, "curl"), stubCurl, 0o755)
	write(filepath.Join(work, "state.env"), "DEMO_URL=http://127.0.0.1:9\nDEMO_ADMIN_PASSWORD=x\nDEMO_ADMIN_TOTP=x\n", 0o600)
	write(filepath.Join(work, "cli-home", ".scn-token-admin"), "cached-token", 0o600)
	write(filepath.Join(work, "cli-home", ".scn-anomaly-actors"), "user:anomaly-demo-1\n", 0o600)

	cmd := exec.Command("bash", filepath.Join(root, "scripts", "demo", "trigger-anomaly.sh"), "reset")
	cmd.Dir = root
	cmd.Env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"KEYORIX_DEMO_DIR="+work, "STUB_CALLS="+calls)
	cmd.Env = append(cmd.Env, extraEnv...)
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("reset must finish even when a delete fails: %v\n%s", err, b)
	}
	c, _ := os.ReadFile(calls)
	return string(b), string(c)
}

func TestAnomalyReset_DeletesThrowawayUserWithoutRemovedFlags(t *testing.T) {
	out, calls := runAnomalyReset(t)
	if !strings.Contains(out, "deleted throwaway account anomaly-demo-1") {
		t.Fatalf("the throwaway account was not deleted:\n%s", out)
	}
	if strings.Contains(calls, "--by") {
		t.Fatalf("reset still passes --by (removed in 0.98.0): %q", calls)
	}
	if !strings.Contains(calls, "--id 7") || !strings.Contains(calls, "--force") {
		t.Fatalf("delete call lost --id/--force: %q", calls)
	}
}

func TestAnomalyReset_RefusedDeleteShowsTheReason(t *testing.T) {
	out, _ := runAnomalyReset(t, "STUB_REFUSE=1")
	if !strings.Contains(out, "REFUSED") || !strings.Contains(out, "403 forbidden: not allowed") {
		t.Fatalf("a refused delete must name the refusal and show the CLI's reason:\n%s", out)
	}
	if strings.Contains(out, "already gone") {
		t.Fatalf("a refused delete must not be reported as already gone:\n%s", out)
	}
}

func TestAnomalyReset_MissingUserIsAlreadyGoneAndNotDeleted(t *testing.T) {
	out, calls := runAnomalyReset(t, "STUB_NO_USER=1")
	if !strings.Contains(out, "already gone") || strings.Contains(out, "REFUSED") {
		t.Fatalf("an account absent from 'user list' is already gone, not refused:\n%s", out)
	}
	if calls != "" {
		t.Fatalf("no delete must be attempted for an absent account: %q", calls)
	}
}
