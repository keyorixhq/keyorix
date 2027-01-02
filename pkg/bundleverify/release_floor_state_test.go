package bundleverify

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// BUNDLE-DEST-ROLLBACK-1: the install-state record outside destDir keeps the latest signed
// released_at imported into destDir, so swapping an older, validly signed manifest record into
// destDir cannot lower the release-date floor (VerifiedReleasedAt alone would follow the swap).

var (
	floorT1 = time.Date(2026, 10, 10, 0, 0, 0, 0, time.UTC)
	floorT2 = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
)

// TestRecordedReleaseFloor_SurvivesSwappedOlderRecord imports B1 (T1) then B2 (T2), puts B1's
// record back into destDir and leaves the install-state record alone: VerifiedReleasedAt now
// says T1, RecordedReleaseFloor still says T2.
func TestRecordedReleaseFloor_SurvivesSwappedOlderRecord(t *testing.T) {
	t.Setenv(installStateDirEnvOverride, t.TempDir())
	priv := fixedTestKey()
	dest := filepath.Join(t.TempDir(), "dest")
	rec := filepath.Join(dest, manifestRecordName)

	raw1, reg := signedBundleAt(t, priv, map[string]string{"charts/a.tgz": "a1"}, "v1.1.0", "update-2026", "", floorT1)
	_, err := Import(bytes.NewReader(raw1), reg, dest, ImportOptions{ServerVariant: VariantStandard, InstalledVersion: "v1.0.0"})
	require.NoError(t, err)
	older, err := os.ReadFile(rec)
	require.NoError(t, err)
	got, ok := RecordedReleaseFloor(dest)
	require.True(t, ok)
	require.True(t, got.Equal(floorT1), "first import records T1, got %v", got)

	raw2, _ := signedBundleAt(t, priv, map[string]string{"charts/a.tgz": "a2"}, "v1.2.0", "update-2026", "", floorT2)
	_, err = Import(bytes.NewReader(raw2), reg, dest, ImportOptions{ServerVariant: VariantStandard})
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(rec, older, 0o600))
	dated, ok := VerifiedReleasedAt(dest, reg)
	require.True(t, ok, "premise: the swapped-in older record verifies")
	require.True(t, dated.Equal(floorT1), "premise: VerifiedReleasedAt follows the swap to T1, got %v", dated)
	got, ok = RecordedReleaseFloor(dest)
	require.True(t, ok)
	require.True(t, got.Equal(floorT2), "the install-state record must keep T2 after the swap, got %v", got)
}

// TestRecordedReleaseFloor_OnlyRises: neither an acknowledged reset of a wiped destDir nor an
// import of an older release (--allow-older-bundle) lowers the recorded floor; a newer release
// raises it.
func TestRecordedReleaseFloor_OnlyRises(t *testing.T) {
	t.Setenv(installStateDirEnvOverride, t.TempDir())
	priv := fixedTestKey()
	dest := filepath.Join(t.TempDir(), "dest")
	raw2, reg := signedBundleAt(t, priv, map[string]string{"charts/a.tgz": "a2"}, "v1.2.0", "update-2026", "", floorT2)
	_, err := Import(bytes.NewReader(raw2), reg, dest, ImportOptions{ServerVariant: VariantStandard, InstalledVersion: "v1.0.0"})
	require.NoError(t, err)

	require.NoError(t, os.RemoveAll(dest))
	raw1, _ := signedBundleAt(t, priv, map[string]string{"charts/a.tgz": "a1"}, "v1.1.0", "update-2026", "", floorT1)
	_, err = Import(bytes.NewReader(raw1), reg, dest, ImportOptions{ServerVariant: VariantStandard,
		AcknowledgeReset: true, InstalledVersion: "v1.0.0", ReplayFloor: "v1.2.0", AllowBelowReplayFloor: true})
	require.NoError(t, err)
	got, ok := RecordedReleaseFloor(dest)
	require.True(t, ok)
	require.True(t, got.Equal(floorT2), "an older import after a reset must not lower the floor, got %v", got)

	t3 := floorT2.Add(10 * 24 * time.Hour)
	raw3, _ := signedBundleAt(t, priv, map[string]string{"charts/a.tgz": "a3"}, "v1.3.0", "update-2026", "", t3)
	_, err = Import(bytes.NewReader(raw3), reg, dest, ImportOptions{ServerVariant: VariantStandard})
	require.NoError(t, err)
	got, ok = RecordedReleaseFloor(dest)
	require.True(t, ok)
	require.True(t, got.Equal(t3), "a newer import raises the floor, got %v", got)
}

// TestRecordedReleaseFloor_OlderCLIRecord: an install-state record written by an older CLI
// (no release_floor) gives no floor and refuses nothing; the next import writes the floor.
func TestRecordedReleaseFloor_OlderCLIRecord(t *testing.T) {
	t.Setenv(installStateDirEnvOverride, t.TempDir())
	priv := fixedTestKey()
	dest := filepath.Join(t.TempDir(), "dest")
	raw1, reg := signedBundleAt(t, priv, map[string]string{"charts/a.tgz": "a1"}, "v1.1.0", "update-2026", "", floorT1)
	_, err := Import(bytes.NewReader(raw1), reg, dest, ImportOptions{ServerVariant: VariantStandard, InstalledVersion: "v1.0.0"})
	require.NoError(t, err)

	// Rewrite the record as an older CLI left it: no release_floor.
	path, err := externalStatePath(dest)
	require.NoError(t, err)
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(b, &m))
	delete(m, "release_floor")
	b, err = json.Marshal(m)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, b, 0o600))
	_, ok := RecordedReleaseFloor(dest)
	require.False(t, ok, "an older CLI's record carries no floor")

	raw2, _ := signedBundleAt(t, priv, map[string]string{"charts/a.tgz": "a2"}, "v1.2.0", "update-2026", "", floorT2)
	_, err = Import(bytes.NewReader(raw2), reg, dest, ImportOptions{ServerVariant: VariantStandard})
	require.NoError(t, err, "an older CLI's record must not make the next import fail")
	got, ok := RecordedReleaseFloor(dest)
	require.True(t, ok)
	require.True(t, got.Equal(floorT2), "the first import by this CLI writes the floor, got %v", got)
}

// TestRecordedReleaseFloor_NoRecord: no install-state directory (disabled), no record, or a
// corrupt one gives no floor.
func TestRecordedReleaseFloor_NoRecord(t *testing.T) {
	_, ok := RecordedReleaseFloor("")
	require.False(t, ok)

	t.Setenv(installStateDirEnvOverride, installStateDisabledValue)
	_, ok = RecordedReleaseFloor(t.TempDir())
	require.False(t, ok, "disabled install state")

	t.Setenv(installStateDirEnvOverride, t.TempDir())
	dest := t.TempDir()
	_, ok = RecordedReleaseFloor(dest)
	require.False(t, ok, "no record yet")

	require.NoError(t, writeExternalInstallRecord(dest, externalStateRecord{Version: "v1.0.0", ReleaseFloor: "not-a-time"}))
	_, ok = RecordedReleaseFloor(dest)
	require.False(t, ok, "unparsable floor")
}
