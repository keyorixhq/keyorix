package bundleverify

import (
	"errors"
	"testing"
)

// TestImport_PrereleaseNeverReplacesFinal: a stable install is never moved to a
// pre-release, even of a higher number; a fresh install or a host already on a
// pre-release may take one.
func TestImport_PrereleaseNeverReplacesFinal(t *testing.T) {
	dest := t.TempDir()
	if err := importBundle(t, dest, "v0.98.0", "final", ""); err != nil {
		t.Fatalf("import final: %v", err)
	}
	err := importBundle(t, dest, "v0.99.0-rc.1", "next-rc", "")
	if !errors.Is(err, ErrPrereleaseOverFinal) || !errors.Is(err, ErrNotUpgrade) {
		t.Fatalf("higher rc over final: want ErrPrereleaseOverFinal (wrapping ErrNotUpgrade), got %v", err)
	}
	if got := stagedContent(t, dest); got != "final" {
		t.Fatalf("staged content = %q after a refused rc, want the final's", got)
	}
	// The next final is still accepted.
	if err := importBundle(t, dest, "v0.99.0", "next-final", ""); err != nil {
		t.Fatalf("next final over final: %v", err)
	}

	// A fresh destination may take a pre-release, and move along the rc line.
	rcDest := t.TempDir()
	for _, v := range []string{"v0.99.0-rc.1", "v0.99.0-rc.2", "v1.0.0-rc.1"} {
		if err := importBundle(t, rcDest, v, v, ""); err != nil {
			t.Fatalf("import %s on an rc host: %v", v, err)
		}
	}
	// ...but never back down the rc line.
	if err := importBundle(t, rcDest, "v0.99.0-rc.2", "old-rc", ""); !errors.Is(err, ErrNotUpgrade) {
		t.Fatalf("older rc over newer rc: want ErrNotUpgrade, got %v", err)
	}
}

func TestCheckUpgrade_Prerelease(t *testing.T) {
	cases := []struct {
		name, version, minFrom, installed string
		wantErr                           error
	}{
		{"rc over same final", "v0.98.0-rc.1", "", "v0.98.0", ErrNotUpgrade},
		{"final over same rc", "v0.98.0", "", "v0.98.0-rc.1", nil},
		{"rc.2 over rc.1", "v0.98.0-rc.2", "", "v0.98.0-rc.1", nil},
		{"rc.10 over rc.9", "v0.98.0-rc.10", "", "v0.98.0-rc.9", nil},
		{"rc.1 over rc.2", "v0.98.0-rc.1", "", "v0.98.0-rc.2", ErrNotUpgrade},
		{"higher rc over final", "v0.99.0-rc.1", "", "v0.98.0", ErrPrereleaseOverFinal},
		{"higher rc over rc", "v0.99.0-rc.1", "", "v0.98.0-rc.3", nil},
		{"first install of an rc", "v0.98.0-rc.1", "", "", nil},
		{"build metadata is not an upgrade", "v0.98.0+b", "", "v0.98.0+a", ErrNotUpgrade},
		{"rc below min-upgrade-from final", "v0.99.0", "v0.98.0", "v0.98.0-rc.1", ErrUpgradeSkipped},
		{"final meets min-upgrade-from", "v0.99.0", "v0.98.0", "v0.98.0", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := &Manifest{Version: c.version, MinUpgradeFrom: c.minFrom}
			err := m.CheckUpgrade(c.installed)
			switch {
			case c.wantErr == nil && err != nil:
				t.Fatalf("want nil, got %v", err)
			case c.wantErr != nil && !errors.Is(err, c.wantErr):
				t.Fatalf("want %v, got %v", c.wantErr, err)
			}
		})
	}
	// A malformed installed version is an error, never an ordering.
	for _, bad := range []string{"v0.98", "v0.98.0-", "v0.98.0-rc.01", "latest"} {
		if err := (&Manifest{Version: "v0.98.0"}).CheckUpgrade(bad); err == nil {
			t.Errorf("installed %q: want an error", bad)
		}
	}
}
