package bundleverify

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// oldReleasedAt is the signing date of the replayed bundle in Fable demo T5.
var oldReleasedAt = time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)

// requireNothingStaged asserts dest holds no component (it may not exist at all).
func requireNothingStaged(t *testing.T, dest string) {
	t.Helper()
	_, err := os.Stat(filepath.Join(dest, "images", "server.tar"))
	require.True(t, os.IsNotExist(err), "a refused bundle must stage nothing, stat err %v", err)
}

// TestImport_ReplayBelowFloorRefusedOnEveryStateReset is Fable demo T5 (F-14) as a
// regression test: a validly signed but old bundle (v0.90.0, released 2001) is refused when
// the running binary is v0.98.0, on every path that resets or bypasses the install state, and
// stages nothing. Before F-14 each of these paths accepted it.
func TestImport_ReplayBelowFloorRefusedOnEveryStateReset(t *testing.T) {
	priv := fixedTestKey()
	files := map[string]string{"images/server.tar": "old"}
	const floor = "v0.98.0"

	cases := []struct {
		name  string
		setup func(t *testing.T) (dest string, o ImportOptions)
	}{
		{"fresh destination, no install state (--force)", func(t *testing.T) (string, ImportOptions) {
			return filepath.Join(t.TempDir(), "dest"), ImportOptions{ServerVariant: VariantStandard}
		}},
		{"external state disabled (KEYORIX_BUNDLE_STATE_DIR=-)", func(t *testing.T) (string, ImportOptions) {
			t.Setenv(installStateDirEnvOverride, installStateDisabledValue)
			return filepath.Join(t.TempDir(), "dest"), ImportOptions{ServerVariant: VariantStandard}
		}},
		{"wiped destination with --reset-install-state", func(t *testing.T) (string, ImportOptions) {
			dest := filepath.Join(t.TempDir(), "dest")
			raw, reg := signedBundleWithKey(t, priv, files, "v0.98.0", "update-2026", "")
			_, err := Import(bytes.NewReader(raw), reg, dest, ImportOptions{ServerVariant: VariantStandard, ReplayFloor: floor})
			require.NoError(t, err)
			require.NoError(t, os.RemoveAll(dest))
			return dest, ImportOptions{ServerVariant: VariantStandard, AcknowledgeReset: true}
		}},
		{"operator-supplied --installed-version below the bundle", func(t *testing.T) (string, ImportOptions) {
			return filepath.Join(t.TempDir(), "dest"), ImportOptions{ServerVariant: VariantStandard, InstalledVersion: "v0.80.0"}
		}},
		{"new --dest next to an existing install", func(t *testing.T) (string, ImportOptions) {
			root := t.TempDir()
			raw, reg := signedBundleWithKey(t, priv, files, "v0.98.0", "update-2026", "")
			_, err := Import(bytes.NewReader(raw), reg, filepath.Join(root, "a"), ImportOptions{ServerVariant: VariantStandard, ReplayFloor: floor})
			require.NoError(t, err)
			return filepath.Join(root, "b"), ImportOptions{ServerVariant: VariantStandard}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dest, o := tc.setup(t)
			o.ReplayFloor = floor
			raw, reg := signedBundleAt(t, priv, files, "v0.90.0", "update-2026", "", oldReleasedAt)
			_, err := Import(bytes.NewReader(raw), reg, dest, o)
			require.ErrorIs(t, err, ErrBelowReplayFloor)
			requireNothingStaged(t, dest)

			// The explicit override is the only way through, and it is reported.
			o.AllowBelowReplayFloor = true
			res, err := Import(bytes.NewReader(raw), reg, dest, o)
			require.NoError(t, err)
			assert.True(t, res.ReplayFloorOverridden)
			assert.Equal(t, "v0.90.0", res.Manifest.Version)
		})
	}
}

// TestManifest_BelowReplayFloor pins the floor comparison: SemVer precedence, equal is not
// below, an empty floor never refuses and an unparseable floor fails closed.
func TestManifest_BelowReplayFloor(t *testing.T) {
	cases := []struct {
		bundle, floor string
		below         bool
		wantErr       bool
	}{
		{"v0.98.0", "v0.98.0", false, false},
		{"v0.99.0", "v0.98.0", false, false},
		{"v0.97.9", "v0.98.0", true, false},
		{"v0.98.0-rc.1", "v0.98.0", true, false},
		{"v0.98.0", "v0.98.0-rc.1", false, false},
		{"v0.98.0", "0.98.0", false, false},
		{"v0.1.0", "", false, false},
		{"v0.1.0", "dev", false, true},
	}
	for _, c := range cases {
		m := &Manifest{Version: c.bundle}
		below, err := m.BelowReplayFloor(c.floor)
		if c.wantErr {
			require.Error(t, err, "%s vs %q", c.bundle, c.floor)
			continue
		}
		require.NoError(t, err, "%s vs %q", c.bundle, c.floor)
		assert.Equal(t, c.below, below, "%s vs %q", c.bundle, c.floor)
	}
}

// TestImport_ReplayFloorRefusesIdempotentReimport: re-staging the installed version is
// normally idempotent, but once the binary is newer than that version the floor applies too.
func TestImport_ReplayFloorRefusesIdempotentReimport(t *testing.T) {
	priv := fixedTestKey()
	dest := t.TempDir()
	raw, reg := signedBundleWithKey(t, priv, map[string]string{"images/server.tar": "97"}, "v0.97.0", "k", "")
	_, err := Import(bytes.NewReader(raw), reg, dest, ImportOptions{ServerVariant: VariantStandard, ReplayFloor: "v0.97.0"})
	require.NoError(t, err)
	_, err = Import(bytes.NewReader(raw), reg, dest, ImportOptions{ServerVariant: VariantStandard, ReplayFloor: "v0.98.0"})
	require.ErrorIs(t, err, ErrBelowReplayFloor)
}

// TestManifest_Age covers the age shown by verify and import.
func TestManifest_Age(t *testing.T) {
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	age, known := (&Manifest{ReleasedAt: now.Add(-200 * 24 * time.Hour)}).Age(now)
	require.True(t, known)
	assert.Greater(t, age, ReleaseAgeWarnAfter)
	_, known = (&Manifest{}).Age(now)
	assert.False(t, known, "a manifest without released_at has no known age")
	age, _ = (&Manifest{ReleasedAt: now.Add(time.Hour)}).Age(now)
	assert.Negative(t, int64(age))
}
