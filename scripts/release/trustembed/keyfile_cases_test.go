package trustembed

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// keyFileCasesPath is the case table this test shares with pkg/trust (TestKeyFileCases there runs
// the same rows through the binary's parser).
const keyFileCasesPath = repoRoot + "/pkg/trust/testdata/keyfile-cases.tsv"

const (
	caseKey1      = "Qh6rqC0ZqVUOgsUpeVKCZYBhqmvZT9XaJIwYMg9i0KM="
	caseKey2      = "hvTHmT3rTVvwQiB3TNLGCZNTZo1M8M38DUzUIxbVHzk="
	caseLicenseKF = "lic-2026=g/ivO0JTDk2u42W3ZRojV/w3rUZSVQ5ToP0j+BuEXgA=@2999-12-31\n"
)

type keyFileCase struct {
	name, gate, binary, gateOutput string
	updatePub                      []byte
}

func readKeyFileCases(t *testing.T) []keyFileCase {
	t.Helper()
	src, err := os.ReadFile(keyFileCasesPath)
	if err != nil {
		t.Fatal(err)
	}
	var cases []keyFileCase
	for i, line := range strings.Split(string(src), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 5 {
			t.Fatalf("%s:%d: %d columns, want 5", keyFileCasesPath, i+1, len(f))
		}
		body, err := strconv.Unquote(f[4])
		if err != nil {
			t.Fatalf("%s:%d: update.pub is not a Go string literal: %v", keyFileCasesPath, i+1, err)
		}
		body = strings.NewReplacer("{K1}", caseKey1, "{K2}", caseKey2).Replace(body)
		for _, v := range []string{f[1], f[2]} {
			if v != "ok" && v != "refuse" {
				t.Fatalf("%s:%d: verdict %q, want ok or refuse", keyFileCasesPath, i+1, v)
			}
		}
		cases = append(cases, keyFileCase{name: f[0], gate: f[1], binary: f[2], gateOutput: f[3], updatePub: []byte(body)})
	}
	if len(cases) == 0 {
		t.Fatalf("%s: no cases", keyFileCasesPath)
	}
	return cases
}

// writeCaseKeys writes the case's update.pub byte for byte (CRLF, a missing final newline and a
// byte-order mark included) and a valid license.pub into a new directory.
func writeCaseKeys(t *testing.T, c keyFileCase) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "update.pub"), c.updatePub, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "license.pub"), []byte(caseLicenseKF), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestKeyFileCases runs every row of the shared table through `make trust-keys-check`, the gate
// `make release` runs, with the key files read by the Makefile exactly as for a release.
func TestKeyFileCases(t *testing.T) {
	for _, c := range readKeyFileCases(t) {
		t.Run(c.name, func(t *testing.T) {
			out, err := runMake(t, "trust-keys-check", "TRUST_KEYS_DIR="+writeCaseKeys(t, c))
			if got := map[bool]string{true: "ok", false: "refuse"}[err == nil]; got != c.gate {
				t.Fatalf("gate: %s, want %s\n%s", got, c.gate, out)
			}
			if c.gateOutput != "-" && !strings.Contains(out, c.gateOutput) {
				t.Fatalf("gate output lacks %q:\n%s", c.gateOutput, out)
			}
			if c.gate == "refuse" && !strings.Contains(out, "refusing the release build") {
				t.Fatalf("a refusal must say it refuses the release:\n%s", out)
			}
		})
	}
}

// TestTrustKeysSpecReleaseRefusesDroppedLine: `spec --release` (the image build for a v* tag)
// exits non-zero and prints no spec when a line would be dropped, naming the line; without
// --release (every make invocation) it keeps warning and passing the other lines on.
func TestTrustKeysSpecReleaseRefusesDroppedLine(t *testing.T) {
	file := filepath.Join(t.TempDir(), "update.pub")
	body := "upd-2026=" + caseKey1 + "@2999-12-31\nupd-2026b=" + caseKey2 + "@2999-12-31;\n"
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	spec := func(args ...string) (stdout, stderr string, err error) {
		cmd := exec.Command("sh", append([]string{filepath.Join(repoRoot, "scripts/release/trust-keys.sh"), "spec"}, args...)...) // #nosec G204 -- fixed script, test-controlled args
		var o, e bytes.Buffer
		cmd.Stdout, cmd.Stderr = &o, &e
		err = cmd.Run()
		return o.String(), e.String(), err
	}
	out, errOut, err := spec("--release", file)
	if err == nil || out != "" {
		t.Fatalf("spec --release accepted a file with a dropped line: err=%v stdout=%q\n%s", err, out, errOut)
	}
	if !strings.Contains(errOut, "update.pub line 2:") {
		t.Fatalf("spec --release must name the dropped line:\n%s", errOut)
	}
	out, errOut, err = spec(file)
	if err != nil || strings.TrimSpace(out) != "upd-2026="+caseKey1+"@2999-12-31" || !strings.Contains(errOut, "line 2 ignored") {
		t.Fatalf("spec without --release: err=%v stdout=%q, want the first key and a warning for line 2\n%s", err, out, errOut)
	}
}

// TestBinaryReadbackRefusesDroppedLine: `binary-readback.sh keys` reads the key files with
// `spec --release`, so a line the build dropped is an error, not a match between two lists that
// both lack the key. The binary is this test binary: a real Go binary that embeds no key list, so
// before the fix the two empty lists compared equal ("keys OK").
func TestBinaryReadbackRefusesDroppedLine(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Fatalf("bash not found: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "update.pub"), []byte("upd-2026="+caseKey1+";\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", filepath.Join(repoRoot, "scripts/release/binary-readback.sh"), "keys", bin, dir) // #nosec G204 -- fixed script, test-controlled args
	cmd.Env = cleanEnv()
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("readback accepted key files with a dropped line:\n%s", out)
	}
	if !strings.Contains(string(out), "update.pub line 1:") {
		t.Fatalf("readback must show spec's message naming the line:\n%s", out)
	}
}
