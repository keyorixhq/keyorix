package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/cli/internal/sigverify/sigtest"
	"github.com/keyorixhq/keyorix/internal/releaseverify"
)

// signedReleaseDirForTest is releaseDirForTest plus a Sigstore bundle over its
// checksums.txt (written as bundleName in the directory unless bundleName is "") and a
// trusted root outside it. It returns the directory, the bundle bytes and the root path.
func signedReleaseDirForTest(t *testing.T, o sigtest.Options, bundleName string) (dir string, bundle []byte, root string) {
	t.Helper()
	dir = releaseDirForTest(t)
	sums, err := os.ReadFile(filepath.Join(dir, "checksums.txt"))
	if err != nil {
		t.Fatal(err)
	}
	o.Artifact = sums
	f, err := sigtest.Build(o)
	if err != nil {
		t.Fatal(err)
	}
	bundle = f.BundleJSON()
	if bundleName != "" {
		if err := os.WriteFile(filepath.Join(dir, bundleName), bundle, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root = filepath.Join(t.TempDir(), "trusted_root.json")
	if err := os.WriteFile(root, f.RootJSON(), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, bundle, root
}

// sigtest.DefaultSAN is the release workflow identity for this tag.
const testReleaseTag = "v1.2.3"

func TestVerifyReleaseCommand_Signature(t *testing.T) {
	verified := func(t *testing.T, code int, out, errs string) {
		t.Helper()
		if code != exitOK {
			t.Fatalf("exit %d, stderr %q\n%s", code, errs, out)
		}
		for _, want := range []string{"signed by " + sigtest.DefaultSAN, "CHECKSUMS OK: 2 files", "SIGNATURE VERIFIED"} {
			if !strings.Contains(out, want) {
				t.Errorf("stdout lacks %q:\n%s", want, out)
			}
		}
		if strings.Contains(out, "SIGNATURE NOT VERIFIED") {
			t.Errorf("stdout says both:\n%s", out)
		}
	}
	// refused: exit 1, the reason on stderr, and no pass line of any kind on stdout.
	refused := func(t *testing.T, code int, out, errs, want string) {
		t.Helper()
		if code != exitFailure || !strings.Contains(errs, want) {
			t.Fatalf("exit %d, stderr %q, want exit %d and %q", code, errs, exitFailure, want)
		}
		for _, bad := range []string{"SIGNATURE VERIFIED", "CHECKSUMS OK"} {
			if strings.Contains(out, bad) {
				t.Errorf("a refused run prints %q:\n%s", bad, out)
			}
		}
	}

	t.Run("signed release with --tag verifies", func(t *testing.T) {
		dir, _, root := signedReleaseDirForTest(t, sigtest.Options{}, "checksums.txt.sigstore.json")
		code, out, errs := runVerifyReleaseForTest(t, dir, "--trusted-root", root, "--tag", testReleaseTag)
		verified(t, code, out, errs)
	})
	t.Run("checksums.txt.bundle is used when there is no .sigstore.json", func(t *testing.T) {
		dir, _, root := signedReleaseDirForTest(t, sigtest.Options{}, "checksums.txt.bundle")
		code, out, errs := runVerifyReleaseForTest(t, dir, "--trusted-root", root, "--tag", testReleaseTag)
		verified(t, code, out, errs)
	})
	t.Run("--bundle outside the directory", func(t *testing.T) {
		dir, bundle, root := signedReleaseDirForTest(t, sigtest.Options{}, "")
		bp := filepath.Join(t.TempDir(), "b.json")
		if err := os.WriteFile(bp, bundle, 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errs := runVerifyReleaseForTest(t, dir, "--trusted-root", root, "--tag", testReleaseTag, "--bundle", bp)
		verified(t, code, out, errs)
	})
	t.Run("--certificate-identity and --certificate-oidc-issuer override the defaults", func(t *testing.T) {
		dir, _, root := signedReleaseDirForTest(t, sigtest.Options{SANs: []string{"release@keyorix.test"}, EmailSAN: true, Issuer: "https://issuer.keyorix.test"}, "checksums.txt.sigstore.json")
		code, out, errs := runVerifyReleaseForTest(t, dir, "--trusted-root", root,
			"--certificate-identity", "release@keyorix.test", "--certificate-oidc-issuer", "https://issuer.keyorix.test")
		if code != exitOK || !strings.Contains(out, "SIGNATURE VERIFIED") {
			t.Fatalf("exit %d, stderr %q\n%s", code, errs, out)
		}
	})

	t.Run("another release's tag is refused before any file is checked", func(t *testing.T) {
		dir, _, root := signedReleaseDirForTest(t, sigtest.Options{}, "checksums.txt.sigstore.json")
		code, out, errs := runVerifyReleaseForTest(t, dir, "--trusted-root", root, "--tag", "v1.2.4")
		refused(t, code, out, errs, "NOT VERIFIED: signature (wrong-identity)")
		if strings.Contains(out, "Checking ") {
			t.Errorf("files were checked after the signature failed:\n%s", out)
		}
	})
	t.Run("a tag whose identity only extends the signed one is refused", func(t *testing.T) {
		dir, _, root := signedReleaseDirForTest(t, sigtest.Options{}, "checksums.txt.sigstore.json")
		code, out, errs := runVerifyReleaseForTest(t, dir, "--trusted-root", root, "--tag", testReleaseTag+"-rc1")
		refused(t, code, out, errs, "(wrong-identity)")
	})
	t.Run("wrong issuer is refused", func(t *testing.T) {
		dir, _, root := signedReleaseDirForTest(t, sigtest.Options{Issuer: "https://token.actions.githubusercontent.com.evil.test"}, "checksums.txt.sigstore.json")
		code, out, errs := runVerifyReleaseForTest(t, dir, "--trusted-root", root, "--tag", testReleaseTag)
		refused(t, code, out, errs, "(wrong-issuer)")
	})
	t.Run("checksums.txt edited after signing is refused", func(t *testing.T) {
		dir, _, root := signedReleaseDirForTest(t, sigtest.Options{}, "checksums.txt.sigstore.json")
		if err := os.WriteFile(filepath.Join(dir, "evil"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		sums, _ := os.ReadFile(filepath.Join(dir, "checksums.txt"))
		sums = append(sums, "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881  evil\n"...)
		if err := os.WriteFile(filepath.Join(dir, "checksums.txt"), sums, 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errs := runVerifyReleaseForTest(t, dir, "--trusted-root", root, "--tag", testReleaseTag)
		refused(t, code, out, errs, "(artifact-mismatch)")
	})
	t.Run("a file that does not match a validly signed checksums.txt is refused", func(t *testing.T) {
		dir, _, root := signedReleaseDirForTest(t, sigtest.Options{}, "checksums.txt.sigstore.json")
		if err := os.WriteFile(filepath.Join(dir, "keyorix_linux_amd64"), []byte("evil"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errs := runVerifyReleaseForTest(t, dir, "--trusted-root", root, "--tag", testReleaseTag)
		refused(t, code, out, errs, "NOT VERIFIED: 1 mismatch")
	})
	t.Run("checksums.txt swapped between the signature and the file check is refused", func(t *testing.T) {
		dir, _, root := signedReleaseDirForTest(t, sigtest.Options{}, "checksums.txt.sigstore.json")
		verifyReleaseFiles = func(d string) (*releaseverify.Result, error) {
			// The same entries in another order: every file still matches, but this is not
			// the checksums.txt the signature covers.
			p := filepath.Join(d, "checksums.txt")
			sums, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.SplitAfter(strings.TrimSuffix(string(sums), "\n"), "\n")
			if err := os.WriteFile(p, []byte(lines[1]+"\n"+strings.TrimSuffix(lines[0], "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return releaseverify.Verify(d)
		}
		code, out, errs := runVerifyReleaseForTest(t, dir, "--trusted-root", root, "--tag", testReleaseTag)
		if code != exitFailure || !strings.Contains(errs, "changed while it was being checked") || strings.Contains(out, "SIGNATURE VERIFIED") {
			t.Fatalf("exit %d, stderr %q\n%s", code, errs, out)
		}
	})
	t.Run("missing bundle is refused", func(t *testing.T) {
		dir, _, root := signedReleaseDirForTest(t, sigtest.Options{}, "")
		code, out, errs := runVerifyReleaseForTest(t, dir, "--trusted-root", root, "--tag", testReleaseTag)
		refused(t, code, out, errs, "(bundle-missing)")
	})
	t.Run("stale trusted root names the reason and its windows, quoted", func(t *testing.T) {
		dir, _, root := signedReleaseDirForTest(t, sigtest.Options{UntrustedCA: true}, "checksums.txt.sigstore.json")
		code, out, errs := runVerifyReleaseForTest(t, dir, "--trusted-root", root, "--tag", testReleaseTag)
		refused(t, code, out, errs, "(trusted-root-stale)")
	})
	t.Run("missing trusted root file is refused", func(t *testing.T) {
		dir, _, _ := signedReleaseDirForTest(t, sigtest.Options{}, "checksums.txt.sigstore.json")
		code, out, errs := runVerifyReleaseForTest(t, dir, "--trusted-root", filepath.Join(t.TempDir(), "nope.json"), "--tag", testReleaseTag)
		refused(t, code, out, errs, "(trusted-root-invalid)")
	})

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"--tag without --trusted-root", []string{"--tag", testReleaseTag}, "--tag needs --trusted-root"},
		{"--bundle without --trusted-root", []string{"--bundle", "b.json"}, "--bundle needs --trusted-root"},
		{"--certificate-identity without --trusted-root", []string{"--certificate-identity", "x"}, "--certificate-identity needs --trusted-root"},
		{"--certificate-oidc-issuer without --trusted-root", []string{"--certificate-oidc-issuer", "x"}, "--certificate-oidc-issuer needs --trusted-root"},
		{"--trusted-root without an identity", []string{"--trusted-root", "r.json"}, "needs --tag"},
		{"a tag that is not vX.Y.Z", []string{"--trusted-root", "r.json", "--tag", "main"}, "not a release tag"},
		{"a tag carrying a path", []string{"--trusted-root", "r.json", "--tag", "v1.2.3/../../x"}, "not a release tag"},
	} {
		t.Run("usage: "+tc.name, func(t *testing.T) {
			code, out, errs := runVerifyReleaseForTest(t, append([]string{releaseDirForTest(t)}, tc.args...)...)
			if code != exitUsage || !strings.Contains(errs, tc.want) || !strings.Contains(errs, "nothing was checked") {
				t.Fatalf("exit %d, stderr %q, want exit %d and %q", code, errs, exitUsage, tc.want)
			}
			if strings.Contains(out, "CHECKSUMS OK") {
				t.Errorf("a usage error printed a pass:\n%s", out)
			}
		})
	}
}
