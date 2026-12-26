package cmd

import (
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/cli/internal/sigverify/sigtest"
)

// UPGRADE-TOOLS-1 (F9): a checksums-only run exits 0, so a script that only looks at the
// exit code accepted an unsigned release. --require-signature makes "no signature was
// checked" a non-zero exit; without it the output says plainly that only checksums were
// verified. Cases: signature good, bad, absent, trusted root absent.
func TestVerifyReleaseCommand_RequireSignature(t *testing.T) {
	notAPass := func(t *testing.T, out string) {
		t.Helper()
		for _, bad := range []string{"SIGNATURE VERIFIED", "CHECKSUMS OK"} {
			if strings.Contains(out, bad) {
				t.Errorf("a refused run prints %q:\n%s", bad, out)
			}
		}
	}

	t.Run("good signature exits 0", func(t *testing.T) {
		dir, _, root := signedReleaseDirForTest(t, sigtest.Options{}, "checksums.txt.sigstore.json")
		code, out, errs := runVerifyReleaseForTest(t, dir, "--require-signature", "--trusted-root", root, "--tag", testReleaseTag)
		if code != exitOK || !strings.Contains(out, "SIGNATURE VERIFIED") {
			t.Fatalf("exit %d, stderr %q\n%s", code, errs, out)
		}
	})
	t.Run("bad signature exits 1", func(t *testing.T) {
		dir, _, root := signedReleaseDirForTest(t, sigtest.Options{}, "checksums.txt.sigstore.json")
		code, out, errs := runVerifyReleaseForTest(t, dir, "--require-signature", "--trusted-root", root, "--tag", "v1.2.4")
		if code != exitFailure || !strings.Contains(errs, "(wrong-identity)") {
			t.Fatalf("exit %d, stderr %q", code, errs)
		}
		notAPass(t, out)
	})
	t.Run("absent signature bundle exits 1", func(t *testing.T) {
		dir, _, root := signedReleaseDirForTest(t, sigtest.Options{}, "")
		code, out, errs := runVerifyReleaseForTest(t, dir, "--require-signature", "--trusted-root", root, "--tag", testReleaseTag)
		if code != exitFailure || !strings.Contains(errs, "(bundle-missing)") {
			t.Fatalf("exit %d, stderr %q", code, errs)
		}
		notAPass(t, out)
	})
	t.Run("trusted root absent (not given) exits 2 and checks nothing", func(t *testing.T) {
		dir, _, _ := signedReleaseDirForTest(t, sigtest.Options{}, "checksums.txt.sigstore.json")
		code, out, errs := runVerifyReleaseForTest(t, dir, "--require-signature")
		if code != exitUsage || !strings.Contains(errs, "--require-signature needs --trusted-root") || !strings.Contains(errs, "nothing was checked") {
			t.Fatalf("exit %d, stderr %q", code, errs)
		}
		notAPass(t, out)
	})
	t.Run("trusted root file missing exits 1", func(t *testing.T) {
		dir, _, _ := signedReleaseDirForTest(t, sigtest.Options{}, "checksums.txt.sigstore.json")
		code, out, errs := runVerifyReleaseForTest(t, dir, "--require-signature", "--trusted-root", dir+"/no-such-root.json", "--tag", testReleaseTag)
		if code != exitFailure || !strings.Contains(errs, "(trusted-root-invalid)") {
			t.Fatalf("exit %d, stderr %q", code, errs)
		}
		notAPass(t, out)
	})
	t.Run("without the flag an unsigned run exits 0 and says only checksums were verified", func(t *testing.T) {
		code, out, errs := runVerifyReleaseForTest(t, releaseDirForTest(t))
		if code != exitOK {
			t.Fatalf("exit %d, stderr %q", code, errs)
		}
		for _, want := range []string{"SIGNATURE NOT VERIFIED", "Only checksums were verified", "--require-signature"} {
			if !strings.Contains(out, want) {
				t.Errorf("stdout lacks %q:\n%s", want, out)
			}
		}
	})
}
