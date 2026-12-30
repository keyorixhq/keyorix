package cmd

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/cli/internal/cliversion"
	"github.com/keyorixhq/keyorix/pkg/bundleverify"
	"github.com/keyorixhq/keyorix/pkg/licenseverify"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

// bundleCLIFixture points `keyorix bundle` at a registry holding a test update key and a
// test license key, with a license granting airgap_updates, and resets every import flag.
type bundleCLIFixture struct {
	t    *testing.T
	priv ed25519.PrivateKey
}

func setBundleVar[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func newBundleCLIFixture(t *testing.T, cliVersion string) *bundleCLIFixture {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
	licPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x43}, ed25519.SeedSize))
	reg := trust.NewRegistry()
	if err := reg.Add(trust.PurposeUpdate, "upd-test", priv.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	if err := reg.Add(trust.PurposeLicense, "lic-test", licPriv.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	token, err := licenseverify.Issue(licenseverify.License{
		Licensee: "test", Plan: "enterprise", Features: []string{licenseverify.FeatureAirgapUpdates},
		IssuedAt: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour), KeyID: "lic-test",
	}, licPriv)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYORIX_BUNDLE_STATE_DIR", t.TempDir())
	setBundleVar(t, &bundleTrustRegistry, func() (*trust.KeyRegistry, error) { return reg, nil })
	setBundleVar(t, &bundleNow, func() time.Time { return time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC) })
	setBundleVar(t, &cliversion.Version, cliVersion)
	licPath := filepath.Join(t.TempDir(), "license.jwt")
	if err := os.WriteFile(licPath, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	setBundleVar(t, &bundleImportLicense, licPath)
	setBundleVar(t, &bundleVerifyInstalled, "")
	setBundleVar(t, &bundleVerifyForce, true)
	setBundleVar(t, &bundleImportForce, true)
	setBundleVar(t, &bundleImportDest, "")
	setBundleVar(t, &bundleImportInstalled, "")
	setBundleVar(t, &bundleImportDeployment, "")
	setBundleVar(t, &bundleImportResetState, false)
	setBundleVar(t, &bundleImportAllowOlder, false)
	setBundleVar(t, &bundleImportVariant, bundleverify.VariantStandard)
	setBundleVar(t, &bundleImportServerConf, "")
	return &bundleCLIFixture{t: t, priv: priv}
}

// bundle writes a signed bundle file and returns its path.
func (f *bundleCLIFixture) bundle(version string, releasedAt time.Time, files map[string]string) string {
	t := f.t
	t.Helper()
	src := t.TempDir()
	for name, body := range files {
		p := filepath.Join(src, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := bundleverify.BuildManifest(src, version, "upd-test", "", releasedAt)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := bundleverify.Sign(m, f.priv)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := bundleverify.WriteBundle(&buf, src, m, sig); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "keyorix-"+version+".tar.gz")
	if err := os.WriteFile(out, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

func (f *bundleCLIFixture) importInto(dest, bundle string) (stdout, stderr string, err error) {
	f.t.Helper()
	bundleImportDest = dest
	stdout, stderr = captureStdoutAndStderr(f.t, func() { err = runBundleImport(bundleImportCmd, []string{bundle}) })
	return stdout, stderr, err
}

var oldRelease = time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)

// TestBundleImport_ReplayRefusedThroughEveryResetFlag is Fable demo T5 (F-14) at the CLI: a
// v0.98.0 CLI refuses a validly signed v0.90.0 bundle with --force, with
// --reset-install-state over a wiped destination, with KEYORIX_BUNDLE_STATE_DIR=- and into a
// new --dest; only --allow-older-bundle imports it, and the override is printed.
func TestBundleImport_ReplayRefusedThroughEveryResetFlag(t *testing.T) {
	cases := map[string]func(t *testing.T, f *bundleCLIFixture) string{
		"--force into a new --dest next to an install": func(t *testing.T, f *bundleCLIFixture) string {
			root := t.TempDir()
			if _, _, err := f.importInto(filepath.Join(root, "a"), f.bundle("v0.98.0", time.Now(), map[string]string{"images/server.tar": "98"})); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(root, "b")
		},
		"KEYORIX_BUNDLE_STATE_DIR=-": func(t *testing.T, f *bundleCLIFixture) string {
			t.Setenv("KEYORIX_BUNDLE_STATE_DIR", "-")
			return filepath.Join(t.TempDir(), "dest")
		},
		"--reset-install-state over a wiped --dest": func(t *testing.T, f *bundleCLIFixture) string {
			dest := filepath.Join(t.TempDir(), "dest")
			if _, _, err := f.importInto(dest, f.bundle("v0.98.0", time.Now(), map[string]string{"images/server.tar": "98"})); err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(dest); err != nil {
				t.Fatal(err)
			}
			bundleImportResetState = true
			return dest
		},
		"--installed-version below the bundle": func(t *testing.T, f *bundleCLIFixture) string {
			bundleImportInstalled = "v0.80.0"
			return filepath.Join(t.TempDir(), "dest")
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			f := newBundleCLIFixture(t, "0.98.0")
			dest := setup(t, f)
			old := f.bundle("v0.90.0", oldRelease, map[string]string{"images/server.tar": "90"})

			_, _, err := f.importInto(dest, old)
			if err == nil || !strings.Contains(err.Error(), "older than the version of this binary") ||
				!strings.Contains(err.Error(), "--allow-older-bundle") {
				t.Fatalf("import of an old bundle: err = %v, want a replay-floor refusal naming --allow-older-bundle", err)
			}
			// Every case starts from a new or wiped --dest, so a refusal leaves no image at all.
			if _, serr := os.Stat(filepath.Join(dest, "images", "server.tar")); !errors.Is(serr, fs.ErrNotExist) {
				t.Fatalf("a refused import left images/server.tar behind (stat err = %v)", serr)
			}

			bundleImportAllowOlder = true
			stdout, stderr, err := f.importInto(dest, old)
			if err != nil {
				t.Fatalf("--allow-older-bundle: %v", err)
			}
			if !strings.Contains(stdout, "replay floor: OVERRIDDEN by --allow-older-bundle (bundle v0.90.0 is older than this CLI 0.98.0)") {
				t.Errorf("stdout lacks the override audit line:\n%s", stdout)
			}
			if !strings.Contains(stderr, "WARNING: --allow-older-bundle imported v0.90.0") {
				t.Errorf("stderr lacks the override warning:\n%s", stderr)
			}
		})
	}
}

// TestBundleImport_ReleasedAtAndAge: verify and import print released_at with its age, and
// warn on stderr above bundleverify.ReleaseAgeWarnAfter only.
func TestBundleImport_ReleasedAtAndAge(t *testing.T) {
	f := newBundleCLIFixture(t, "0.98.0")
	fresh := f.bundle("v0.98.0", time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC), map[string]string{"a": "1"})
	stale := f.bundle("v0.99.0", time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC), map[string]string{"a": "2"})

	stdout, stderr := captureStdoutAndStderr(t, func() {
		if err := runBundleVerify(bundleVerifyCmd, []string{fresh}); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(stdout, "released:   2026-12-02T00:00:00Z (10 days ago)") || strings.Contains(stderr, "released") {
		t.Errorf("verify fresh: stdout=%q stderr=%q", stdout, stderr)
	}
	stdout, stderr = captureStdoutAndStderr(t, func() {
		if err := runBundleVerify(bundleVerifyCmd, []string{stale}); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(stdout, "(225 days ago)") || !strings.Contains(stderr, "released 225 days ago (more than 180)") {
		t.Errorf("verify stale: stdout=%q stderr=%q", stdout, stderr)
	}

	dest := filepath.Join(t.TempDir(), "dest")
	stdout, _, err := f.importInto(dest, fresh)
	if err != nil || !strings.Contains(stdout, "released:  2026-12-02T00:00:00Z (10 days ago)") {
		t.Fatalf("import fresh: err=%v stdout=%q", err, stdout)
	}
	stdout, stderr, err = f.importInto(dest, stale)
	if err != nil || !strings.Contains(stdout, "(225 days ago)") || !strings.Contains(stderr, "more than 180") {
		t.Fatalf("import stale: err=%v stdout=%q stderr=%q", err, stdout, stderr)
	}
}

// TestBundleVerify_WarnsBelowReplayFloor: verify does not refuse an old bundle but says
// import will.
func TestBundleVerify_WarnsBelowReplayFloor(t *testing.T) {
	f := newBundleCLIFixture(t, "0.98.0")
	_, stderr := captureStdoutAndStderr(t, func() {
		if err := runBundleVerify(bundleVerifyCmd, []string{f.bundle("v0.90.0", oldRelease, map[string]string{"a": "1"})}); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(stderr, "`bundle import` refuses it") {
		t.Errorf("stderr = %q", stderr)
	}
}

// TestBundleImport_DevBuildHasNoFloor: an unstamped CLI says it applies no floor.
func TestBundleImport_DevBuildHasNoFloor(t *testing.T) {
	f := newBundleCLIFixture(t, "dev")
	_, stderr, err := f.importInto(filepath.Join(t.TempDir(), "d"), f.bundle("v0.90.0", oldRelease, map[string]string{"a": "1"}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr, "replay floor") || !strings.Contains(stderr, "not applied") {
		t.Errorf("stderr = %q", stderr)
	}
}
