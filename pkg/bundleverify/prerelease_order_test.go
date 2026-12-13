package bundleverify

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// importBundle signs a one-file bundle at version with the fixed test key and imports it
// through ExtractAllowingStateReset. One key for every call, so the signed manifest record a
// previous import left in dest verifies against the registry of the next one.
func importBundle(t *testing.T, dest, version, content, installedFlag string) error {
	t.Helper()
	raw, reg := signedBundleWithKey(t, fixedTestKey(), map[string]string{"images/a.tar": content}, version, "update-2026", "")
	_, err := ExtractAllowingStateReset(bytes.NewReader(raw), reg, dest, installedFlag, false)
	return err
}

func stagedContent(t *testing.T, dest string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dest, "images", "a.tar"))
	if err != nil {
		t.Fatalf("read staged component: %v", err)
	}
	return string(b)
}

// TestImport_RCCannotReplaceFinal: after the final v0.98.0 is imported, the earlier
// v0.98.0-rc.1 bundle is refused and the final's files stay in place, whether the
// installed version comes from the persisted marker or from --installed-version.
func TestImport_RCCannotReplaceFinal(t *testing.T) {
	for _, flag := range []string{"", "v0.98.0"} {
		t.Run("installed-flag="+flag, func(t *testing.T) {
			dest := t.TempDir()
			if err := importBundle(t, dest, "v0.98.0", "final", ""); err != nil {
				t.Fatalf("import final: %v", err)
			}
			err := importBundle(t, dest, "v0.98.0-rc.1", "rc", flag)
			if !errors.Is(err, ErrNotUpgrade) {
				t.Fatalf("rc over final: want ErrNotUpgrade, got %v", err)
			}
			if got := stagedContent(t, dest); got != "final" {
				t.Fatalf("staged content = %q after a refused rc, want the final's", got)
			}
			if v, ok, err := PersistedInstalledVersion(dest); err != nil || !ok || v != "v0.98.0" {
				t.Fatalf("persisted version = %q, %v, %v; want v0.98.0", v, ok, err)
			}
		})
	}
}

// TestImport_FinalReplacesRC: a host that ran v0.98.0-rc.1 takes the final v0.98.0
// without --reset-install-state.
func TestImport_FinalReplacesRC(t *testing.T) {
	for _, flag := range []string{"", "v0.98.0-rc.1"} {
		t.Run("installed-flag="+flag, func(t *testing.T) {
			dest := t.TempDir()
			if err := importBundle(t, dest, "v0.98.0-rc.1", "rc", ""); err != nil {
				t.Fatalf("import rc: %v", err)
			}
			if err := importBundle(t, dest, "v0.98.0", "final", flag); err != nil {
				t.Fatalf("final over rc: %v", err)
			}
			if got := stagedContent(t, dest); got != "final" {
				t.Fatalf("staged content = %q, want the final's", got)
			}
			if v, _, _ := PersistedInstalledVersion(dest); v != "v0.98.0" {
				t.Fatalf("persisted version = %q, want v0.98.0", v)
			}
		})
	}
}
