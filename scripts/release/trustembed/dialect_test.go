package trustembed

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// gateShells are the shells the release gate is run under: sh is the Makefile's and the
// Dockerfile's (bash in sh mode on macOS, dash on Debian/Ubuntu, busybox ash in Alpine); dash,
// bash and ksh (ksh93 runs the last element of a pipeline in the current shell) when installed.
var gateShells = []string{"sh", "dash", "bash", "ksh"}

// TestTrustKeysGateSameVerdictUnderEveryShell (T-07) runs every row of the shared case table
// through `spec` and `check` under each installed shell of gateShells and two locales, and wants
// the table's gate verdict from each. It names the shells it ran; sh must be among them. It does
// not cover a shell or awk that is not installed here (busybox: run the alpine commands in
// docs/operations/trust-key-custody.md).
func TestTrustKeysGateSameVerdictUnderEveryShell(t *testing.T) {
	script := filepath.Join(repoRoot, "scripts/release/trust-keys.sh")
	var ran []string
	for _, sh := range gateShells {
		path, err := exec.LookPath(sh)
		if err != nil {
			if sh == "sh" {
				t.Fatalf("no sh: %v", err)
			}
			continue
		}
		ran = append(ran, sh)
		for _, locale := range []string{"C", "en_US.UTF-8"} {
			run := func(args ...string) (string, string, error) {
				cmd := exec.Command(path, append([]string{script}, args...)...) // #nosec G204 -- fixed script, test-controlled args
				cmd.Env = append(cleanEnv(), "LC_ALL="+locale, "LANG="+locale)
				var o, e bytes.Buffer
				cmd.Stdout, cmd.Stderr = &o, &e
				err := cmd.Run()
				return strings.TrimSpace(o.String()), e.String(), err
			}
			for _, c := range readKeyFileCases(t) {
				t.Run(sh+"/"+locale+"/"+c.name, func(t *testing.T) {
					dir := writeCaseKeys(t, c)
					upd, lic := filepath.Join(dir, "update.pub"), filepath.Join(dir, "license.pub")
					updSpec, _, err := run("spec", upd)
					if err != nil {
						t.Fatalf("spec: %v", err)
					}
					licSpec, _, err := run("spec", lic)
					if err != nil {
						t.Fatalf("spec: %v", err)
					}
					_, out, err := run("check", updSpec, upd, licSpec, lic)
					if got := map[bool]string{true: "ok", false: "refuse"}[err == nil]; got != c.gate {
						t.Fatalf("%s: gate %s, want %s\n%s", sh, got, c.gate, out)
					}
				})
			}
			// A refused license key after a good update key: the shape an exit inside a
			// pipeline let through under ksh93 (the update check's exit 0 ended the script).
			t.Run(sh+"/"+locale+"/bad license after a good update key", func(t *testing.T) {
				_, out, err := run("check", "upd-2026="+caseKey1, "TRUST_UPDATE_KEYS",
					"lic-2026=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "TRUST_LICENSE_KEYS")
				if err == nil {
					t.Fatalf("%s accepted an all-zero license key:\n%s", sh, out)
				}
			})
		}
	}
	t.Logf("gate run under: %s", strings.Join(ran, ", "))
}

// TestTrustKeysScriptDialectRules (T-07) checks the two dialect rules of trust-keys.sh and
// trust-fingerprints.sh that no one installed shell can show: each pins LC_ALL=C, and no
// pipeline feeds a loop or a brace group (an `exit` there ends the whole script under ksh93 and
// only the subshell elsewhere). It reads the text; it does not prove the scripts portable.
func TestTrustKeysScriptDialectRules(t *testing.T) {
	for _, name := range []string{"scripts/release/trust-keys.sh", "scripts/release/trust-fingerprints.sh"} {
		src, err := os.ReadFile(filepath.Join(repoRoot, name))
		if err != nil {
			t.Fatal(err)
		}
		if !regexp.MustCompile(`(?m)^LC_ALL=C\nexport LC_ALL$`).Match(src) {
			t.Errorf("%s must set and export LC_ALL=C at the top level", name)
		}
		pipeIntoLoop := regexp.MustCompile(`(^|[^|])\|[ \t]*(\{|\(|while\b|until\b|for\b)`)
		for i, line := range strings.Split(string(src), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			if pipeIntoLoop.MatchString(line) {
				t.Errorf("%s:%d: a pipeline into a loop or group (use a here-document): %s", name, i+1, strings.TrimSpace(line))
			}
		}
	}
}
