package cmd

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/bundleverify"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

// rotateCLIToNewKey makes `keyorix bundle` trust only a new update key, upd-2027 (and the
// fixture's license key), as a CLI built after the update key was rotated, and returns a
// writer of bundles signed by it.
func rotateCLIToNewKey(t *testing.T) func(version string, files map[string]string) string {
	t.Helper()
	newKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x27}, ed25519.SeedSize))
	licPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x43}, ed25519.SeedSize)) // the fixture's license key
	reg := trust.NewRegistry()
	if err := reg.Add(trust.PurposeUpdate, "upd-2027", newKey.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	if err := reg.Add(trust.PurposeLicense, "lic-test", licPriv.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	setBundleVar(t, &bundleTrustRegistry, func() (*trust.KeyRegistry, error) { return reg, nil })
	return func(version string, files map[string]string) string {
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
		m, err := bundleverify.BuildManifest(src, version, "upd-2027", "", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		sig, err := bundleverify.Sign(m, newKey)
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
}

// TestBundleImport_AfterKeyRotation is T-11 at the CLI: v0.97.0 imported under upd-test, the
// CLI rebuilt to trust only upd-2027, v0.98.0 signed by upd-2027 imports into the same --dest
// and says which retired key it accepted the previous import for.
func TestBundleImport_AfterKeyRotation(t *testing.T) {
	f := newBundleCLIFixture(t, "0.97.0")
	dest := filepath.Join(t.TempDir(), "dest")
	if _, _, err := f.importInto(dest, f.bundle("v0.97.0", time.Now(), map[string]string{"charts/keyorix-0.97.0.tgz": "97"})); err != nil {
		t.Fatal(err)
	}
	newBundle := rotateCLIToNewKey(t)
	stdout, _, err := f.importInto(dest, newBundle("v0.98.0", map[string]string{"charts/keyorix-0.98.0.tgz": "98"}))
	if err != nil {
		t.Fatalf("import after rotation: %v", err)
	}
	for _, want := range []string{
		"previous import: signed by key-id upd-test, which this binary no longer trusts",
		"accepted because the install-state record pinned it when v0.97.0 was imported on ",
		"- charts/keyorix-0.97.0.tgz",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
}

// TestBundleImport_AfterKeyRotationRefusalSaysWhatToDo: when nothing outside --dest vouches for
// the previous import (here the install-state directory is new), the refusal names the
// retired key-id, the release date and the way out, and the way out works.
func TestBundleImport_AfterKeyRotationRefusalSaysWhatToDo(t *testing.T) {
	f := newBundleCLIFixture(t, "0.97.0")
	dest := filepath.Join(t.TempDir(), "dest")
	if _, _, err := f.importInto(dest, f.bundle("v0.97.0", time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC), map[string]string{"images/server.tar": "97"})); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYORIX_BUNDLE_STATE_DIR", t.TempDir())
	newBundle := rotateCLIToNewKey(t)
	v98 := newBundle("v0.98.0", map[string]string{"images/server.tar": "98"})

	_, _, err := f.importInto(dest, v98)
	if err == nil {
		t.Fatal("import over unvouched history signed by a retired key succeeded")
	}
	for _, want := range []string{
		"import refused (fail-closed, nothing staged)",
		`key-id "upd-test" signed the import of v0.97.0`,
		"released 2026-11-25",
		"no trusted key for key-id",
		"import into a new, empty --dest",
		"--reset-install-state and --installed-version",
		"not after a compromise",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "images", "server.tar")); string(b) != "97" {
		t.Fatalf("dest changed: %q", b)
	}

	if _, _, err := f.importInto(filepath.Join(t.TempDir(), "fresh"), v98); err != nil {
		t.Fatalf("the documented way out (a new, empty --dest) failed: %v", err)
	}
}
