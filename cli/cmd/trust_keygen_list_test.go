package cmd

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/licenseverify"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

// setKeygen sets every keygen flag (tests share the package-level flag variables) and fixes
// the clock at 2026-12-18 12:00 UTC.
func setKeygen(t *testing.T, purpose, keyID, dir, validUntil string, force bool, replaces string) {
	t.Helper()
	trustKeygenPurpose, trustKeygenKeyID, trustKeygenDir = purpose, keyID, dir
	trustKeygenValidUntil, trustKeygenForce, trustKeygenReplaces = validUntil, force, replaces
	trustNow = func() time.Time { return time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { trustNow = time.Now })
}

func readTestPub(t *testing.T, path string) ed25519.PublicKey {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- test temp path
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		t.Fatalf("%s: no PEM", path)
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return k.(ed25519.PublicKey)
}

func dirFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G304 -- test temp path
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = string(b)
	}
	return out
}

// TestTrustKeygen_PrintsFingerprintPurposeAndLineToCommit (T-06): keygen prints the
// fingerprint of the key it wrote (pkg/trust's definition, full and paper form), the purpose,
// the validity end and the exact deploy/trust line, and that line parses back to the same key.
func TestTrustKeygen_PrintsFingerprintPurposeAndLineToCommit(t *testing.T) {
	dir := t.TempDir()
	setKeygen(t, "license", "license-2026", dir, "2028-06-30", false, "")
	out := captureStdout(t, func() {
		if err := runTrustKeygen(trustKeygenCmd, nil); err != nil {
			t.Fatalf("keygen: %v", err)
		}
	})
	pub := readTestPub(t, filepath.Join(dir, "license-2026.public.pem"))
	line := "license-2026=" + trust.EncodePublicKeyBase64(pub) + "@2028-06-30"
	for _, want := range []string{
		"purpose:     license (signs license tokens",
		"valid until: 2028-06-30",
		"full:  " + trust.Fingerprint(pub),
		"paper: " + trust.FingerprintShort(pub),
		"Line to commit in deploy/trust/license.pub:\n  " + line + "\n",
		"licenseKeysB64=" + line + "\"",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("keygen output lacks %q:\n%s", want, out)
		}
	}
	keys, err := trust.ParseKeyFile(trust.PurposeLicense, []byte(line+"\n"))
	if err != nil || len(keys) != 1 || !keys[0].PublicKey.Equal(pub) {
		t.Fatalf("the printed line does not parse back to the written key: %v %+v", err, keys)
	}
}

// TestTrustKeygen_RefusesBadInputBeforeWriting: --valid-until is required, must be a calendar
// date and not before today; the key-id has the release gate's charset (it also names the
// files, so "../x" would write outside --dir). Nothing is written on any refusal.
func TestTrustKeygen_RefusesBadInputBeforeWriting(t *testing.T) {
	for name, tc := range map[string]struct{ keyID, until, want string }{
		"no valid-until":      {"update-2026", "", "--valid-until YYYY-MM-DD is required"},
		"not a date":          {"update-2026", "2028-02-30", "bad validity end"},
		"yesterday":           {"update-2026", "2026-12-17", "before today (2026-12-18 UTC)"},
		"key-id leaves --dir": {"../update-2026", "2028-06-30", "bad key-id"},
		"key-id with a slash": {"a/b", "2028-06-30", "bad key-id"},
		"look-alike letter":   {"updаte-2026", "2028-06-30", "bad key-id"},
	} {
		parent := t.TempDir()
		dir := filepath.Join(parent, "keys")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		setKeygen(t, "update", tc.keyID, dir, tc.until, false, "")
		err := runTrustKeygen(trustKeygenCmd, nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
		if ee, ok := errors.AsType[*exitError](err); !ok || ee.code != exitUsage {
			t.Errorf("%s: exit code is not the usage code: %v", name, err)
		}
		inDir, _ := os.ReadDir(dir)
		inParent, _ := os.ReadDir(parent)
		if n := len(inDir) + len(inParent) - 1; n != 0 {
			t.Errorf("%s: %d files written", name, n)
		}
	}
	// Today is accepted: the release gate refuses only a date before the day it runs.
	setKeygen(t, "update", "update-2026", t.TempDir(), "2026-12-18", false, "")
	captureStdout(t, func() {
		if err := runTrustKeygen(trustKeygenCmd, nil); err != nil {
			t.Fatalf("valid-until today: %v", err)
		}
	})
}

// TestTrustKeygen_ForceNeedsTheOldPublicLine (T-06): --force alone no longer overwrites a key
// pair; it needs --replaces with the line of the public key being replaced. A missing or wrong
// line leaves both files byte-for-byte unchanged.
func TestTrustKeygen_ForceNeedsTheOldPublicLine(t *testing.T) {
	dir := t.TempDir()
	setKeygen(t, "update", "update-2026", dir, "2028-06-30", false, "")
	captureStdout(t, func() {
		if err := runTrustKeygen(trustKeygenCmd, nil); err != nil {
			t.Fatalf("first keygen: %v", err)
		}
	})
	before := dirFiles(t, dir)
	oldPub := readTestPub(t, filepath.Join(dir, "update-2026.public.pem"))
	oldLine := "update-2026=" + trust.EncodePublicKeyBase64(oldPub)

	otherPub := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	for name, tc := range map[string]struct {
		force    bool
		replaces string
		want     string
	}{
		"no force":                {false, "", "refusing to overwrite a signing key"},
		"force alone":             {true, "", "only together with --replaces"},
		"force, other key":        {true, "update-2026=" + trust.EncodePublicKeyBase64(otherPub), "does not match the existing public key"},
		"force, other key-id":     {true, "update-2027=" + trust.EncodePublicKeyBase64(oldPub), "does not match the existing public key"},
		"force, truncated line":   {true, oldLine[:len(oldLine)-2], "does not match the existing public key"},
		"replaces without force":  {false, oldLine, "refusing to overwrite a signing key"},
		"force, other key, dated": {true, "update-2026=" + trust.EncodePublicKeyBase64(otherPub) + "@2028-06-30", "does not match"},
	} {
		setKeygen(t, "update", "update-2026", dir, "2029-06-30", tc.force, tc.replaces)
		err := runTrustKeygen(trustKeygenCmd, nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
		after := dirFiles(t, dir)
		if len(after) != len(before) || after["update-2026.private.pem"] != before["update-2026.private.pem"] || after["update-2026.public.pem"] != before["update-2026.public.pem"] {
			t.Fatalf("%s: the key pair changed on a refusal", name)
		}
	}

	// A pair whose public half is gone cannot be named: refused, private key untouched.
	pubOnlyDir := t.TempDir()
	setKeygen(t, "update", "update-2026", pubOnlyDir, "2028-06-30", false, "")
	captureStdout(t, func() { _ = runTrustKeygen(trustKeygenCmd, nil) })
	if err := os.Remove(filepath.Join(pubOnlyDir, "update-2026.public.pem")); err != nil {
		t.Fatal(err)
	}
	priv := dirFiles(t, pubOnlyDir)["update-2026.private.pem"]
	setKeygen(t, "update", "update-2026", pubOnlyDir, "2028-06-30", true, oldLine)
	if err := runTrustKeygen(trustKeygenCmd, nil); err == nil || !strings.Contains(err.Error(), "cannot name the key being replaced") {
		t.Fatalf("missing public half: err = %v", err)
	}
	if dirFiles(t, pubOnlyDir)["update-2026.private.pem"] != priv {
		t.Fatal("private key changed although its public half was missing")
	}

	// --replaces naming a pair that does not exist is a usage mistake.
	setKeygen(t, "update", "update-2030", dir, "2028-06-30", true, oldLine)
	if err := runTrustKeygen(trustKeygenCmd, nil); err == nil || !strings.Contains(err.Error(), "there is none for \"update-2030\"") {
		t.Fatalf("--replaces without a pair: err = %v", err)
	}

	// The right line (as keygen printed it, date included) replaces the pair.
	setKeygen(t, "update", "update-2026", dir, "2029-06-30", true, oldLine+"@2028-06-30")
	out := captureStdout(t, func() {
		if err := runTrustKeygen(trustKeygenCmd, nil); err != nil {
			t.Fatalf("replace with the right line: %v", err)
		}
	})
	newPub := readTestPub(t, filepath.Join(dir, "update-2026.public.pem"))
	if newPub.Equal(oldPub) || !strings.Contains(out, "@2029-06-30") {
		t.Fatalf("pair not replaced: %s", out)
	}
}

func writeTrustDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func seedPub(seed byte) ed25519.PublicKey {
	s := make([]byte, ed25519.SeedSize)
	for i := range s {
		s[i] = seed
	}
	return ed25519.NewKeyFromSeed(s).Public().(ed25519.PublicKey)
}

var spaces = regexp.MustCompile(` +`)

// TestTrustList_KeyFile (T-06): `trust list <dir>` prints key-id, purpose, validity end,
// expired or not by the clock, and the fingerprint for each key of deploy/trust; a missing
// file says that a build refuses that purpose.
func TestTrustList_KeyFile(t *testing.T) {
	p1, p2, p3 := seedPub(1), seedPub(2), seedPub(3)
	dir := writeTrustDir(t, map[string]string{
		"update.pub": "# Keyorix release trust anchor (update bundles): PUBLIC key only\n" +
			"update-2026=" + trust.EncodePublicKeyBase64(p1) + "@2028-06-30\n" +
			"update-2025=" + trust.EncodePublicKeyBase64(p2) + "@2026-12-17\n" +
			"update-old=" + trust.EncodePublicKeyBase64(p3) + "\n",
	})
	setKeygen(t, "", "", "", "", false, "")
	trustListPurpose = ""
	out := captureStdout(t, func() {
		if err := runTrustList(trustListCmd, []string{dir}); err != nil {
			t.Fatalf("trust list: %v", err)
		}
	})
	out = spaces.ReplaceAllString(out, " ")
	for _, want := range []string{
		"(today 2026-12-18 UTC)",
		"PURPOSE KEY-ID VALID-UNTIL STATUS FINGERPRINT (SHA-256)",
		"update update-2025 2026-12-17 EXPIRED (refused) " + trust.Fingerprint(p2),
		"update update-2026 2028-06-30 trusted " + trust.Fingerprint(p1),
		"update update-old - trusted, no end " + trust.Fingerprint(p3),
		"license - - - (no key: a build from it refuses every license)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("trust list lacks %q:\n%s", want, out)
		}
	}

	// One file: purpose from the name; --purpose for another name; a contradiction refused.
	file := filepath.Join(dir, "update.pub")
	out = captureStdout(t, func() {
		if err := runTrustList(trustListCmd, []string{file}); err != nil {
			t.Fatalf("trust list file: %v", err)
		}
	})
	if strings.Contains(out, "license") || !strings.Contains(out, trust.Fingerprint(p1)) {
		t.Fatalf("single file listing:\n%s", out)
	}
	other := filepath.Join(dir, "candidate.txt")
	if err := os.WriteFile(other, []byte("license-2026="+trust.EncodePublicKeyBase64(p1)+"@2028-06-30\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runTrustList(trustListCmd, []string{other}); err == nil || !strings.Contains(err.Error(), "pass --purpose") {
		t.Fatalf("unnamed file without --purpose: %v", err)
	}
	trustListPurpose = "update"
	captureStdout(t, func() {
		if err := runTrustList(trustListCmd, []string{file}); err != nil {
			t.Fatalf("--purpose matching the name: %v", err)
		}
	})
	trustListPurpose = "license"
	if err := runTrustList(trustListCmd, []string{file}); err == nil || !strings.Contains(err.Error(), "contradicts the file name") {
		t.Fatalf("contradicting --purpose: %v", err)
	}
	out = captureStdout(t, func() {
		if err := runTrustList(trustListCmd, []string{other}); err != nil {
			t.Fatalf("--purpose license: %v", err)
		}
	})
	if !strings.Contains(out, "license") || !strings.Contains(out, trust.Fingerprint(p1)) {
		t.Fatalf("--purpose listing:\n%s", out)
	}
	trustListPurpose = ""
}

// TestTrustList_RefusesMalformedFile: a key line the binary would refuse fails the listing and
// names the file and line; nothing is listed from a half-good file.
func TestTrustList_RefusesMalformedFile(t *testing.T) {
	dir := writeTrustDir(t, map[string]string{
		"license.pub": "license-2026=" + trust.EncodePublicKeyBase64(seedPub(1)) + "@2028-06-30\nlicense-2027=" + trust.EncodePublicKeyBase64(seedPub(2)) + "@2028-02-30\n",
	})
	setKeygen(t, "", "", "", "", false, "")
	trustListPurpose = ""
	var err error
	out := captureStdout(t, func() { err = runTrustList(trustListCmd, []string{dir}) })
	if err == nil || !strings.Contains(err.Error(), "license.pub: line 2:") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(out, "license-2026") {
		t.Fatalf("listed keys from a refused file:\n%s", out)
	}
}

// TestTrustList_Embedded: without an argument the keys embedded in this binary are listed. A
// `go test` binary embeds none, so both purposes say so.
func TestTrustList_Embedded(t *testing.T) {
	setKeygen(t, "", "", "", "", false, "")
	out := captureStdout(t, func() {
		if err := runTrustList(trustListCmd, nil); err != nil {
			t.Fatalf("trust list: %v", err)
		}
	})
	out = spaces.ReplaceAllString(out, " ")
	for _, want := range []string{
		"Trusted keys embedded in this binary (today 2026-12-18 UTC):",
		"update - - - (none embedded: this binary refuses every update bundle)",
		"license - - - (none embedded: this binary refuses every license)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("trust list lacks %q:\n%s", want, out)
		}
	}
}

// TestTrustHelp_SaysWhatExists (T-09): the group's help names both subcommands and makes no
// claim about which published releases embed a key.
func TestTrustHelp_SaysWhatExists(t *testing.T) {
	if strings.Contains(trustCmd.Long, "inspect") || strings.Contains(trustCmd.Long, "published release") {
		t.Fatalf("trust help still claims inspect / published-release state:\n%s", trustCmd.Long)
	}
	names := map[string]bool{}
	for _, c := range trustCmd.Commands() {
		names[c.Name()] = true
	}
	if !names["keygen"] || !names["list"] {
		t.Fatalf("trust subcommands = %v", names)
	}
}

// TestLicenseStatus_ExitCodeForInvalidAndExpired (T-22d): `license status` exits 1 for a token
// that is invalid or expired, and 0 for none, active and expiring_soon.
func TestLicenseStatus_ExitCodeForInvalidAndExpired(t *testing.T) {
	tok := filepath.Join(t.TempDir(), "license.token")
	if err := os.WriteFile(tok, []byte("not-a-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	licenseStatusFile, licenseStatusDeployment, licenseStatusGraceHours = tok, "", 0
	t.Cleanup(func() { licenseStatusFile = "" })
	var err error
	out := captureStdout(t, func() { err = runLicenseStatus(licenseStatusCmd, nil) })
	if !strings.Contains(out, "state:    invalid") {
		t.Fatalf("status output:\n%s", out)
	}
	if ee, ok := errors.AsType[*exitError](err); !ok || ee.code != exitFailure || !strings.Contains(err.Error(), "license is invalid") {
		t.Fatalf("invalid token: err = %v, want exit code %d", err, exitFailure)
	}

	licenseStatusFile = ""
	out = captureStdout(t, func() { err = runLicenseStatus(licenseStatusCmd, nil) })
	if err != nil || !strings.Contains(out, "state:    none") {
		t.Fatalf("no token: err = %v\n%s", err, out)
	}

	for state, wantErr := range map[licenseverify.State]bool{
		licenseverify.StateExpired:      true,
		licenseverify.StateInvalid:      true,
		licenseverify.StateActive:       false,
		licenseverify.StateExpiringSoon: false,
		licenseverify.StateNone:         false,
	} {
		err := licenseStatusError(licenseverify.Status{State: state, Reason: "r"})
		if (err != nil) != wantErr {
			t.Errorf("state %s: err = %v, want error %v", state, err, wantErr)
		}
		if ee, ok := errors.AsType[*exitError](err); wantErr && (!ok || ee.code != exitFailure) {
			t.Errorf("state %s: exit code not %d", state, exitFailure)
		}
	}
}

// TestTrustList_StructuredOutput: -o json prints one object per key, nothing else on stdout.
func TestTrustList_StructuredOutput(t *testing.T) {
	p1 := seedPub(1)
	dir := writeTrustDir(t, map[string]string{
		"update.pub": "update-2025=" + trust.EncodePublicKeyBase64(p1) + "@2026-12-17\n",
	})
	setKeygen(t, "", "", "", "", false, "")
	trustListPurpose, trustListFormat = "", outputJSON
	t.Cleanup(func() { trustListFormat = outputTable })
	out := captureStdout(t, func() {
		if err := runTrustList(trustListCmd, []string{dir}); err != nil {
			t.Fatalf("trust list -o json: %v", err)
		}
	})
	var rows []trustKeyRow
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	want := trustKeyRow{Purpose: "update", KeyID: "update-2025", PublicKey: trust.EncodePublicKeyBase64(p1),
		ValidUntil: "2026-12-17", Expired: true, Fingerprint: trust.Fingerprint(p1)}
	if len(rows) != 1 || rows[0] != want {
		t.Fatalf("rows = %+v, want [%+v]", rows, want)
	}
	trustListFormat = "csv"
	if err := runTrustList(trustListCmd, []string{dir}); err == nil || !strings.Contains(err.Error(), "unsupported output format") {
		t.Fatalf("-o csv: %v", err)
	}
}
