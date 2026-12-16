package cmd

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestBundleImport_ListsRemovedStaleFiles is Fable demo T3 (F-15) at the CLI.
func TestBundleImport_ListsRemovedStaleFiles(t *testing.T) {
	f := newBundleCLIFixture(t, "0.97.0")
	dest := filepath.Join(t.TempDir(), "dest")
	if _, _, err := f.importInto(dest, f.bundle("v0.97.0", time.Now(), map[string]string{"charts/keyorix-0.97.0.tgz": "97"})); err != nil {
		t.Fatal(err)
	}
	stdout, _, err := f.importInto(dest, f.bundle("v0.98.0", time.Now(), map[string]string{"charts/keyorix-0.98.0.tgz": "98"}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "removed 1 file(s)") || !strings.Contains(stdout, "- charts/keyorix-0.97.0.tgz") {
		t.Errorf("stdout = %q", stdout)
	}
	charts, _ := filepath.Glob(filepath.Join(dest, "charts", "keyorix-*.tgz"))
	if len(charts) != 1 {
		t.Errorf("charts = %v, want exactly one", charts)
	}
}

// TestBundleImport_AfterCommitFailureSaysRerun: when a step after the components are in place
// fails (here the external install-state record, written last, into a read-only state
// directory), the CLI says the components are staged and to re-run, not "nothing staged",
// still prints the override audit line, and the re-run completes the import.
func TestBundleImport_AfterCommitFailureSaysRerun(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod read-only is not enforced for uid 0; the failure this test provokes cannot occur")
	}
	f := newBundleCLIFixture(t, "0.98.0")
	stateDir := t.TempDir()
	t.Setenv("KEYORIX_BUNDLE_STATE_DIR", stateDir)
	if err := os.Chmod(stateDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(stateDir, 0o700) })
	dest := filepath.Join(t.TempDir(), "dest")
	bundleImportAllowOlder = true
	old := f.bundle("v0.90.0", oldRelease, map[string]string{"images/server.tar": "90"})

	stdout, _, err := f.importInto(dest, old)
	if err == nil || !strings.Contains(err.Error(), "import incomplete") || !strings.Contains(err.Error(), "re-run the same command") ||
		strings.Contains(err.Error(), "nothing staged") {
		t.Fatalf("err = %v, want the after-commit message", err)
	}
	if !strings.Contains(stdout, "replay floor: OVERRIDDEN by --allow-older-bundle (bundle v0.90.0 is older than this CLI 0.98.0)") {
		t.Errorf("stdout lacks the override audit line on the error path:\n%s", stdout)
	}
	if b, rerr := os.ReadFile(filepath.Join(dest, "images", "server.tar")); rerr != nil || string(b) != "90" {
		t.Fatalf("components should be in place: %q, %v", b, rerr)
	}

	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.importInto(dest, old); err != nil {
		t.Fatalf("re-run: %v", err)
	}
	if entries, _ := os.ReadDir(stateDir); len(entries) == 0 {
		t.Error("re-run did not write the external install-state record")
	}
}

// TestBundleImport_DocumentedRecoveryPaths runs the two procedures docs/operator/airgap-bundles.md
// gives, so the page cannot drift from the behaviour:
//   - a --dest staged by a CLI without .keyorix-manifest.signed is refused; moving it aside and
//     importing into the same path works with --reset-install-state and --installed-version;
//   - a rollback to an older release is --allow-older-bundle into a new, empty --dest.
func TestBundleImport_DocumentedRecoveryPaths(t *testing.T) {
	t.Run("legacy --dest without a manifest record", func(t *testing.T) {
		f := newBundleCLIFixture(t, "0.98.0")
		dest := filepath.Join(t.TempDir(), "dest")
		if _, _, err := f.importInto(dest, f.bundle("v0.98.0", time.Now(), map[string]string{"charts/keyorix-0.98.0.tgz": "98"})); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dest, ".keyorix-manifest.signed")); err != nil {
			t.Fatal(err)
		}
		next := f.bundle("v0.99.0", time.Now(), map[string]string{"charts/keyorix-0.99.0.tgz": "99"})
		if _, _, err := f.importInto(dest, next); err == nil || !strings.Contains(err.Error(), "cannot be verified") {
			t.Fatalf("legacy --dest: err = %v, want the previous-manifest refusal", err)
		}
		if err := os.Rename(dest, dest+".old"); err != nil {
			t.Fatal(err)
		}
		bundleImportForce = false
		bundleImportInstalled = "v0.98.0"
		if _, _, err := f.importInto(dest, next); err == nil || !strings.Contains(err.Error(), "--reset-install-state") {
			t.Fatalf("same path without --reset-install-state: err = %v, want the install-state refusal", err)
		}
		bundleImportResetState = true
		if _, _, err := f.importInto(dest, next); err != nil {
			t.Fatalf("documented migration (same path, --reset-install-state --installed-version): %v", err)
		}
	})
	t.Run("rollback into a new --dest", func(t *testing.T) {
		f := newBundleCLIFixture(t, "0.98.0")
		root := t.TempDir()
		if _, _, err := f.importInto(filepath.Join(root, "current"), f.bundle("v0.98.0", time.Now(), map[string]string{"a": "98"})); err != nil {
			t.Fatal(err)
		}
		old := f.bundle("v0.97.0", time.Now(), map[string]string{"a": "97"})
		bundleImportAllowOlder = true
		if _, _, err := f.importInto(filepath.Join(root, "current"), old); err == nil {
			t.Fatal("--allow-older-bundle over the newer install in the same --dest must still be refused (no-downgrade)")
		}
		if _, _, err := f.importInto(filepath.Join(root, "rollback"), old); err != nil {
			t.Fatalf("documented rollback (--allow-older-bundle, new --dest): %v", err)
		}
	})
}

// TestBundleImport_ExternalRecordFailureOnUpgradeRecovers: on an upgrade over an existing
// install, when only the external install-state record (written last) fails, the marker
// already names the new version while the external record still names the old one. The CLI
// must say to re-run with --reset-install-state, and that re-run completes the import.
func TestBundleImport_ExternalRecordFailureOnUpgradeRecovers(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod read-only is not enforced for uid 0; the failure this test provokes cannot occur")
	}
	f := newBundleCLIFixture(t, "0.98.0")
	stateDir := t.TempDir()
	t.Setenv("KEYORIX_BUNDLE_STATE_DIR", stateDir)
	dest := filepath.Join(t.TempDir(), "dest")
	if _, _, err := f.importInto(dest, f.bundle("v0.98.0", time.Now(), map[string]string{"a": "98"})); err != nil {
		t.Fatal(err)
	}
	// Make the existing external record read-only so its rewrite fails.
	var records []string
	_ = filepath.WalkDir(stateDir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			records = append(records, p)
		}
		return nil
	})
	if len(records) != 1 {
		t.Fatalf("external records = %v, want one", records)
	}
	if err := os.Chmod(records[0], 0o400); err != nil {
		t.Fatal(err)
	}
	next := f.bundle("v0.99.0", time.Now(), map[string]string{"a": "99"})
	_, _, err := f.importInto(dest, next)
	if err == nil || !strings.Contains(err.Error(), "import incomplete") || !strings.Contains(err.Error(), "--reset-install-state") {
		t.Fatalf("err = %v, want the after-commit message naming --reset-install-state", err)
	}

	if err := os.Chmod(records[0], 0o600); err != nil {
		t.Fatal(err)
	}
	bundleImportResetState = true
	if _, _, err := f.importInto(dest, next); err != nil {
		t.Fatalf("re-run with --reset-install-state: %v", err)
	}
	bundleImportResetState = false
	if _, _, err := f.importInto(dest, f.bundle("v1.0.0", time.Now(), map[string]string{"a": "100"})); err != nil {
		t.Fatalf("next upgrade after recovery (install state consistent again): %v", err)
	}
}
