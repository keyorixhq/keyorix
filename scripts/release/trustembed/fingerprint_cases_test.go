package trustembed

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// fp is the fingerprint of a base64 public key computed here, independently of
// scripts/release/trustfp and pkg/trust: SHA-256 of the raw 32 bytes, lowercase hex.
func fp(t *testing.T, b64 string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != 32 {
		t.Fatalf("test key %q: %v (%d bytes)", b64, err, len(raw))
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

const caseLicenseKey = "g/ivO0JTDk2u42W3ZRojV/w3rUZSVQ5ToP0j+BuEXgA="

// fpReplacer turns {FP1}, {FP2} and {FPL} in a case's reference into the fingerprints of
// caseKey1, caseKey2 and the license key of caseLicenseKF.
func fpReplacer(t *testing.T) *strings.Replacer {
	t.Helper()
	return strings.NewReplacer("{FP1}", fp(t, caseKey1), "{FP2}", fp(t, caseKey2), "{FPL}", fp(t, caseLicenseKey))
}

// writeFingerprintCase writes update.pub (license.pub is always caseLicenseKF) and the reference,
// byte for byte, into a new directory and returns the key directory and the reference path.
func writeFingerprintCase(t *testing.T, updatePub, ref string) (keysDir, refPath string) {
	t.Helper()
	keysDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(keysDir, "update.pub"), []byte(updatePub), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keysDir, "license.pub"), []byte(caseLicenseKF), 0o600); err != nil {
		t.Fatal(err)
	}
	refPath = filepath.Join(t.TempDir(), "fingerprints.txt")
	if err := os.WriteFile(refPath, []byte(fpReplacer(t).Replace(ref)), 0o600); err != nil {
		t.Fatal(err)
	}
	return keysDir, refPath
}

// TestTrustFingerprintCases runs each case through `make trust-fingerprints-check`, the step
// `make release` runs after trust-keys-check, with the key files read by the Makefile exactly as
// for a release and the reference passed as TRUST_FINGERPRINTS_REF. A refusal must name the
// key-id (want) and say it refuses the release.
func TestTrustFingerprintCases(t *testing.T) {
	const (
		upd1    = "upd-2026=" + caseKey1 + "@2999-12-31\n"
		goodRef = "# purpose key-id fingerprint\nupdate upd-2026 {FP1}\nlicense lic-2026 {FPL}\n"
	)
	cases := []struct {
		name, updatePub, ref string
		makeArgs             []string
		ok                   bool
		want                 string
	}{
		{name: "equal", updatePub: upd1, ref: goodRef, ok: true, want: `ok: update key "upd-2026" fingerprint`},
		{name: "one key swapped", updatePub: "upd-2026=" + caseKey2 + "@2999-12-31\n", ref: goodRef,
			want: `update key "upd-2026": embedded fingerprint`},
		{name: "a key added", updatePub: upd1 + "upd-2027=" + caseKey2 + "@2999-12-31\n", ref: goodRef,
			want: `update key "upd-2027" is embedded but has no reference line`},
		{name: "a key dropped", updatePub: upd1, ref: goodRef + "update upd-2027 {FP2}\n",
			want: `update key "upd-2027" is in the reference (line 4) but not embedded`},
		{name: "wrong-length digest", updatePub: upd1, ref: "update upd-2026 {FP1}0\nlicense lic-2026 {FPL}\n",
			want: `update key "upd-2026": fingerprint is not 64 lowercase hex digits (65 characters)`},
		{name: "short digest", updatePub: upd1, ref: "update upd-2026 3a4197c1baf31b9e\nlicense lic-2026 {FPL}\n",
			want: `update key "upd-2026": fingerprint is not 64 lowercase hex digits (16 characters)`},
		{name: "CRLF and BOM, equal", updatePub: upd1, ref: "\ufeff" + strings.ReplaceAll(goodRef, "\n", "\r\n"), ok: true,
			want: `ok: license key "lic-2026" fingerprint`},
		{name: "CRLF and BOM, key swapped", updatePub: "upd-2026=" + caseKey2 + "@2999-12-31\n",
			ref: "\ufeffupdate upd-2026 {FP1}\r\nlicense lic-2026 {FPL}\r\n", want: `update key "upd-2026": embedded fingerprint`},
		{name: "BOM on the only update line", updatePub: upd1, ref: "\ufeffupdate upd-2026 {FP1}\nlicense lic-2026 {FPL}\n", ok: true,
			want: `ok: update key "upd-2026"`},
		{name: "upper-case digest", updatePub: upd1, ref: "update upd-2026 " + strings.ToUpper(fp(t, caseKey1)) + "\nlicense lic-2026 {FPL}\n",
			want: `update key "upd-2026": fingerprint is not 64 lowercase hex digits`},
		{name: "purposes exchanged", updatePub: upd1, ref: "license upd-2026 {FP1}\nupdate lic-2026 {FPL}\n",
			want: `update key "upd-2026" is embedded but has no reference line`},
		{name: "a line listed twice", updatePub: upd1, ref: goodRef + "update upd-2026 {FP2}\n",
			want: `update key "upd-2026" is listed twice (first on line 2)`},
		{name: "a line with two fields", updatePub: upd1, ref: "update {FP1}\nlicense lic-2026 {FPL}\n",
			want: `update key "upd-2026" is embedded but has no reference line`},
		{name: "no fingerprint line", updatePub: upd1, ref: "# nothing recorded yet\n\n",
			want: "the reference holds no fingerprint line"},
		// The check covers the list the build embeds: a make variable that replaces the file is
		// compared too, not the file it replaced.
		{name: "key replaced by a make variable", updatePub: upd1, ref: goodRef,
			makeArgs: []string{"TRUST_UPDATE_KEYS=upd-2026=" + caseKey2}, want: `update key "upd-2026": embedded fingerprint`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir, ref := writeFingerprintCase(t, c.updatePub, c.ref)
			out, err := runMake(t, append([]string{"trust-fingerprints-check", "TRUST_KEYS_DIR=" + dir, "TRUST_FINGERPRINTS_REF=" + ref}, c.makeArgs...)...)
			if (err == nil) != c.ok {
				t.Fatalf("check: err=%v, want ok=%v\n%s", err, c.ok, out)
			}
			if !strings.Contains(out, c.want) {
				t.Fatalf("output lacks %q:\n%s", c.want, out)
			}
			if !c.ok && !strings.Contains(out, "refusing the release build") {
				t.Fatalf("a refusal must say it refuses the release:\n%s", out)
			}
			if c.ok && strings.Contains(out, "FAIL") {
				t.Fatalf("a pass printed a failure:\n%s", out)
			}
		})
	}
}

// TestTrustFingerprintsWithoutReference: no reference prints the UNVERIFIED banner and the
// fingerprints and passes; TRUST_FINGERPRINTS_REQUIRED=1 makes it a refusal; a reference path
// that does not exist is always a refusal.
func TestTrustFingerprintsWithoutReference(t *testing.T) {
	dir, _ := writeFingerprintCase(t, "upd-2026="+caseKey1+"@2999-12-31\n", "")
	out, err := runMake(t, "trust-fingerprints-check", "TRUST_KEYS_DIR="+dir)
	if err != nil || !strings.Contains(out, "UNVERIFIED: no out-of-band fingerprint reference") ||
		!strings.Contains(out, `unverified: update key "upd-2026" fingerprint `+fp(t, caseKey1)) {
		t.Fatalf("no reference: err=%v, want exit 0 with the UNVERIFIED banner and the fingerprints\n%s", err, out)
	}
	out, err = runMake(t, "trust-fingerprints-check", "TRUST_KEYS_DIR="+dir, "TRUST_FINGERPRINTS_REQUIRED=1")
	if err == nil || !strings.Contains(out, "TRUST_FINGERPRINTS_REQUIRED=1") || !strings.Contains(out, "refusing the release build") {
		t.Fatalf("no reference, required: err=%v, want a refusal\n%s", err, out)
	}
	missing := filepath.Join(t.TempDir(), "absent.txt")
	out, err = runMake(t, "trust-fingerprints-check", "TRUST_KEYS_DIR="+dir, "TRUST_FINGERPRINTS_REF="+missing)
	if err == nil || !strings.Contains(out, "missing or unreadable") {
		t.Fatalf("missing reference: err=%v, want a refusal\n%s", err, out)
	}
}

// TestTrustFingerprintsPrintIsTheReferenceFormat: `print` gives one "<purpose> <key-id>
// <fingerprint>" line per key with the SHA-256 of the raw key computed here, and `make
// trust-fingerprints` puts the same lines in the release-notes block.
func TestTrustFingerprintsPrintIsTheReferenceFormat(t *testing.T) {
	dir, _ := writeFingerprintCase(t, "upd-2026="+caseKey1+"@2999-12-31\nupd-2027="+caseKey2+"@2999-12-31\n", "")
	want := fpReplacer(t).Replace("update upd-2026 {FP1}\nupdate upd-2027 {FP2}\nlicense lic-2026 {FPL}\n")
	if out, err := runScript(t, dir, "print"); err != nil || out != want {
		t.Fatalf("print: err=%v\ngot:\n%s\nwant:\n%s", err, out, want)
	}
	out, err := runMake(t, "trust-fingerprints", "TRUST_KEYS_DIR="+dir)
	if err != nil || !strings.Contains(out, "```\n# purpose key-id fingerprint\n"+want+"```\n") {
		t.Fatalf("make trust-fingerprints: err=%v, want the print lines in a code block\n%s", err, out)
	}
}

func runScript(t *testing.T, keysDir string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("sh", append([]string{filepath.Join(repoRoot, "scripts/release/trust-fingerprints.sh")}, args...)...) // #nosec G204 -- fixed script, test-controlled args
	cmd.Env = append(cleanEnv(), "TRUST_KEYS_DIR="+keysDir)
	out, err := cmd.Output()
	return string(out), err
}

// TestReleaseRunsTheFingerprintCheck: `make release` depends on trust-fingerprints-check, and
// that target on trust-keys-check, so the comparison runs after the shape gate (also under -j).
func TestReleaseRunsTheFingerprintCheck(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(repoRoot, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^release:.*\btrust-fingerprints-check\b`).Match(src) {
		t.Error("make release must depend on trust-fingerprints-check")
	}
	if !regexp.MustCompile(`(?m)^trust-fingerprints-check: trust-keys-check$`).Match(src) {
		t.Error("trust-fingerprints-check must depend on trust-keys-check")
	}
}

// TestTrustFingerprintsSameVerdictUnderEveryShell runs check directly (not through make) under
// each installed shell of gateShells and two locales: an equal reference, the same with CRLF and
// a byte-order mark, and a swapped key. It names the shells it ran; sh must be among them.
func TestTrustFingerprintsSameVerdictUnderEveryShell(t *testing.T) {
	script := filepath.Join(repoRoot, "scripts/release/trust-fingerprints.sh")
	const goodRef = "update upd-2026 {FP1}\nlicense lic-2026 {FPL}\n"
	cases := []struct {
		name, updatePub, ref string
		ok                   bool
	}{
		{"equal", "upd-2026=" + caseKey1 + "@2999-12-31\n", goodRef, true},
		{"CRLF and BOM", "upd-2026=" + caseKey1 + "@2999-12-31\n", "\ufeff" + strings.ReplaceAll(goodRef, "\n", "\r\n"), true},
		{"key swapped", "upd-2026=" + caseKey2 + "@2999-12-31\n", goodRef, false},
	}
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
			for _, c := range cases {
				t.Run(sh+"/"+locale+"/"+c.name, func(t *testing.T) {
					dir, ref := writeFingerprintCase(t, c.updatePub, c.ref)
					cmd := exec.Command(path, script, "check", ref) // #nosec G204 -- fixed script, test-controlled args
					cmd.Env = append(cleanEnv(), "TRUST_KEYS_DIR="+dir, "LC_ALL="+locale, "LANG="+locale)
					out, err := cmd.CombinedOutput()
					if (err == nil) != c.ok {
						t.Fatalf("%s: err=%v, want ok=%v\n%s", sh, err, c.ok, out)
					}
				})
			}
		}
	}
	t.Logf("check run under: %s", strings.Join(ran, ", "))
}
