package cmd

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// runVerifyReleaseForTest drives the real command tree and returns exit code, stdout, stderr.
func runVerifyReleaseForTest(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	isolateCredentials(t)
	verifyReleaseTrustedRoot = ""
	t.Cleanup(func() { verifyReleaseTrustedRoot = ""; rootCmd.SetOut(nil) })
	var out, errb bytes.Buffer
	rootCmd.SetOut(&out)
	code = Run(append([]string{"verify-release"}, args...), &errb)
	return code, out.String(), errb.String()
}

func releaseDirForTest(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{"keyorix_linux_amd64": "cli", "keyorix_linux_amd64.sbom.cdx.json": "{}"}
	var sums strings.Builder
	for _, n := range []string{"keyorix_linux_amd64", "keyorix_linux_amd64.sbom.cdx.json"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(files[n]), 0o600); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256([]byte(files[n])), n)
	}
	if err := os.WriteFile(filepath.Join(dir, "checksums.txt"), []byte(sums.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestVerifyReleaseCommand_ExitCodes(t *testing.T) {
	t.Run("good directory exits 0 and says the signature was not checked", func(t *testing.T) {
		code, out, errs := runVerifyReleaseForTest(t, releaseDirForTest(t))
		if code != exitOK {
			t.Fatalf("exit %d, stderr %q", code, errs)
		}
		for _, want := range []string{"CHECKSUMS OK: 2 files", "SIGNATURE NOT VERIFIED"} {
			if !strings.Contains(out, want) {
				t.Errorf("stdout lacks %q:\n%s", want, out)
			}
		}
	})
	t.Run("tampered file exits 1", func(t *testing.T) {
		dir := releaseDirForTest(t)
		if err := os.WriteFile(filepath.Join(dir, "keyorix_linux_amd64"), []byte("evil"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errs := runVerifyReleaseForTest(t, dir)
		if code != exitFailure || !strings.Contains(errs, "NOT VERIFIED: 1 mismatch") {
			t.Fatalf("exit %d, stderr %q", code, errs)
		}
		if strings.Contains(out, "CHECKSUMS OK") {
			t.Errorf("a failed run must not print the success line:\n%s", out)
		}
	})
	t.Run("extra file exits 1", func(t *testing.T) {
		dir := releaseDirForTest(t)
		if err := os.WriteFile(filepath.Join(dir, "stray"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, _, errs := runVerifyReleaseForTest(t, dir); code != exitFailure || !strings.Contains(errs, "1 extra") {
			t.Fatalf("exit %d, stderr %q", code, errs)
		}
	})
	t.Run("escape sequence in an extra file name is not echoed raw", func(t *testing.T) {
		dir := releaseDirForTest(t)
		name := "x\x1b[1A\x1b[2K\rCHECKSUMS OK: 2 files match checksums.txt.\x1b[8m"
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errs := runVerifyReleaseForTest(t, dir)
		if code != exitFailure {
			t.Fatalf("exit %d, stderr %q", code, errs)
		}
		for _, s := range []string{out, errs} {
			if strings.ContainsAny(s, "\x1b\r\u009b\u202e") {
				t.Errorf("output carries a raw control character from a file name: %q", s)
			}
		}
	})
	t.Run("C1 control and bidi override in an extra file name are not echoed raw", func(t *testing.T) {
		dir := releaseDirForTest(t)
		name := "a\u009b2J\u202egpj.exe"
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errs := runVerifyReleaseForTest(t, dir)
		if code != exitFailure {
			t.Fatalf("exit %d, stderr %q", code, errs)
		}
		for _, s := range []string{out, errs} {
			if strings.ContainsAny(s, "\u009b\u202e") {
				t.Errorf("output carries a raw C1/bidi character from a file name: %q", s)
			}
		}
	})
	t.Run("a plain non-ASCII name is still shown readably", func(t *testing.T) {
		dir := releaseDirForTest(t)
		if err := os.WriteFile(filepath.Join(dir, "größe"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, _ := runVerifyReleaseForTest(t, dir)
		if code != exitFailure || !strings.Contains(out, "größe") {
			t.Fatalf("exit %d, stdout %q", code, out)
		}
	})
	t.Run("missing directory exits 1", func(t *testing.T) {
		if code, _, errs := runVerifyReleaseForTest(t, filepath.Join(t.TempDir(), "absent")); code != exitFailure || !strings.Contains(errs, "NOT VERIFIED") {
			t.Fatalf("exit %d, stderr %q", code, errs)
		}
	})
	t.Run("no directory is a usage error", func(t *testing.T) {
		if code, _, _ := runVerifyReleaseForTest(t); code != exitUsage {
			t.Fatalf("exit %d, want %d", code, exitUsage)
		}
	})
	t.Run("--trusted-root is refused, not ignored, and nothing is reported as checked", func(t *testing.T) {
		code, out, errs := runVerifyReleaseForTest(t, releaseDirForTest(t), "--trusted-root", "root.json")
		if code != exitFailure || !strings.Contains(errs, "nothing was checked") {
			t.Fatalf("exit %d, stderr %q", code, errs)
		}
		if strings.Contains(out, "CHECKSUMS OK") {
			t.Errorf("stdout claims a pass:\n%s", out)
		}
	})
}
