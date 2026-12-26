package trustembed

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// checkBinary runs `trust-fingerprints.sh check-binary BIN [REF]` (the step server/Dockerfile runs
// on the server binary it just built) with extra environment and returns its exit code and the
// stdout and stderr together.
func checkBinary(t *testing.T, extraEnv []string, args ...string) (code int, out string) {
	t.Helper()
	cmd := exec.Command("sh", append([]string{filepath.Join(repoRoot, "scripts/release/trust-fingerprints.sh"), "check-binary"}, args...)...) // #nosec G204 -- fixed script, test-controlled args
	cmd.Env = append(cleanEnv(), extraEnv...)
	b, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0, string(b)
	case errors.As(err, &ee):
		return ee.ExitCode(), string(b)
	default:
		t.Fatalf("run check-binary: %v", err)
		return -1, ""
	}
}

// TestTrustFingerprintsCheckBinary builds a real CLI that embeds the key files (make build-cli,
// the same -X flags as the server image build) and compares what the BINARY holds with a
// reference: matching passes; a wrong fingerprint, an embedded key with no reference line, a
// reference line with no embedded key, a malformed, empty or missing reference and a binary that
// embeds no key all refuse, naming the key-id. Without a reference: UNVERIFIED and exit 0, an error
// with TRUST_FINGERPRINTS_REQUIRED=1.
func TestTrustFingerprintsCheckBinary(t *testing.T) {
	const updPub = "upd-2026=" + caseKey1 + "@2999-12-31\nupd-2027=" + caseKey2 + "@2999-12-31\n"
	keysDir, goodRef := writeFingerprintCase(t, updPub,
		"# ceremony\nupdate upd-2026 {FP1}\nupdate upd-2027 {FP2}\nlicense lic-2026 {FPL}\n")
	bin := buildCLI(t, keysDir)

	cases := []struct {
		name   string
		ref    string // reference text; "" = use goodRef as written above
		code   int
		want   []string // substrings of the output
		unwant []string
	}{
		{name: "match", code: 0, want: []string{`ok: key "upd-2026"`, `ok: key "upd-2027"`, `ok: key "lic-2026"`}},
		{name: "wrong fingerprint", ref: "update upd-2026 {FP1}\nupdate upd-2027 {FP1}\nlicense lic-2026 {FPL}\n", code: 1,
			want: []string{`FAIL: key "upd-2027": embedded fingerprint`, "refusing the build"}, unwant: []string{`key "upd-2026": embedded`}},
		{name: "embedded key without reference line", ref: "update upd-2026 {FP1}\nlicense lic-2026 {FPL}\n", code: 1,
			want: []string{`FAIL: key "upd-2027" is embedded but has no reference line`}},
		{name: "reference line without embedded key", ref: "update upd-2026 {FP1}\nupdate upd-2027 {FP2}\nupdate upd-2028 {FP2}\nlicense lic-2026 {FPL}\n", code: 1,
			want: []string{`FAIL: key "upd-2028" is in the reference (line 3) but not embedded`}},
		{name: "swapped fingerprints of two keys", ref: "update upd-2026 {FP2}\nupdate upd-2027 {FP1}\nlicense lic-2026 {FPL}\n", code: 1,
			want: []string{`key "upd-2026": embedded fingerprint`, `key "upd-2027": embedded fingerprint`}},
		{name: "malformed line", ref: "update upd-2026 {FP1}\nupdate upd-2027\nlicense lic-2026 {FPL}\n", code: 1,
			want: []string{"reference line 2: 2 fields"}},
		{name: "uppercase fingerprint", ref: "update upd-2026 {FP1}\nupdate upd-2027 {FP2}\nlicense lic-2026 {FPL_UPPER}\n", code: 1,
			want: []string{"not 64 lowercase hex digits"}},
		{name: "reference without a fingerprint line", ref: "# nothing recorded\n", code: 1,
			want: []string{"the reference holds no fingerprint line", `key "upd-2026" is embedded but has no reference line`}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ref := goodRef
			if c.ref != "" {
				ref = filepath.Join(t.TempDir(), "ref.txt")
				text := fpReplacer(t).Replace(c.ref)
				text = strings.ReplaceAll(text, "{FPL_UPPER}", strings.ToUpper(fp(t, caseLicenseKey)))
				if err := os.WriteFile(ref, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			code, out := checkBinary(t, nil, bin, ref)
			if code != c.code {
				t.Fatalf("exit %d, want %d\n%s", code, c.code, out)
			}
			for _, w := range c.want {
				if !strings.Contains(out, w) {
					t.Errorf("output lacks %q\n%s", w, out)
				}
			}
			for _, u := range c.unwant {
				if strings.Contains(out, u) {
					t.Errorf("output has %q\n%s", u, out)
				}
			}
		})
	}

	t.Run("reference taken from TRUST_FINGERPRINTS_REF", func(t *testing.T) {
		if code, out := checkBinary(t, []string{"TRUST_FINGERPRINTS_REF=" + goodRef}, bin); code != 0 {
			t.Fatalf("exit %d, want 0\n%s", code, out)
		}
	})
	t.Run("missing reference file", func(t *testing.T) {
		code, out := checkBinary(t, nil, bin, filepath.Join(t.TempDir(), "nope.txt"))
		if code != 1 || !strings.Contains(out, "is missing or unreadable") {
			t.Fatalf("exit %d, want 1 with the missing-file message\n%s", code, out)
		}
	})
	t.Run("no reference is UNVERIFIED and passes", func(t *testing.T) {
		code, out := checkBinary(t, nil, bin, "")
		if code != 0 || !strings.Contains(out, "UNVERIFIED") || !strings.Contains(out, `unverified: key "upd-2026" fingerprint `+fp(t, caseKey1)) {
			t.Fatalf("exit %d, want 0 with the UNVERIFIED banner and the embedded fingerprints\n%s", code, out)
		}
	})
	t.Run("no reference with TRUST_FINGERPRINTS_REQUIRED=1 refuses", func(t *testing.T) {
		code, out := checkBinary(t, []string{"TRUST_FINGERPRINTS_REQUIRED=1"}, bin, "")
		if code != 1 || !strings.Contains(out, "TRUST_FINGERPRINTS_REQUIRED=1") {
			t.Fatalf("exit %d, want 1 naming TRUST_FINGERPRINTS_REQUIRED=1\n%s", code, out)
		}
	})
	t.Run("binary that embeds no key", func(t *testing.T) {
		// Not this test binary: it holds the fixture key lines as string constants, which the
		// read-back (by string shape) would count. trustfp links pkg/trust and no -X key.
		absRoot, err := filepath.Abs(repoRoot)
		if err != nil {
			t.Fatal(err)
		}
		keyless := filepath.Join(t.TempDir(), "keyless")
		build := exec.Command("go", "build", "-o", keyless, "./scripts/release/trustfp") // #nosec G204 -- fixed package
		build.Dir = absRoot
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("go build trustfp: %v\n%s", err, out)
		}
		code, out := checkBinary(t, nil, keyless, goodRef)
		if code != 1 || !strings.Contains(out, `key "upd-2026" is in the reference (line 2) but not embedded`) {
			t.Fatalf("exit %d, want 1: a reference that lists keys cannot be met by a binary with none\n%s", code, out)
		}
	})
	t.Run("no such binary", func(t *testing.T) {
		code, out := checkBinary(t, nil, filepath.Join(t.TempDir(), "absent"), goodRef)
		if code != 1 || !strings.Contains(out, "no such binary") {
			t.Fatalf("exit %d, want 1 with no such binary\n%s", code, out)
		}
	})
}
