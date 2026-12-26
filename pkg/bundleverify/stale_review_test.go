package bundleverify

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// importV1ThenV2 imports v1 into dest, runs between, then imports v2 and returns its result.
func importV1ThenV2(t *testing.T, dest string, v1, v2 map[string]string, between func()) (*ImportResult, error) {
	t.Helper()
	priv := fixedTestKey()
	raw, reg := signedBundleWithKey(t, priv, v1, "v1.0.0", "k", "")
	_, err := Import(bytes.NewReader(raw), reg, dest, ImportOptions{ServerVariant: VariantStandard})
	require.NoError(t, err)
	between()
	raw, reg = signedBundleWithKey(t, priv, v2, "v1.1.0", "k", "")
	return Import(bytes.NewReader(raw), reg, dest, ImportOptions{ServerVariant: VariantStandard})
}

// TestRemoveStaleFiles_AliasOfNewComponentKept: a stale path that is the same file as a
// component of the new release is kept, so cleanup never deletes what the import just
// installed. On a case-insensitive filesystem NOTES.txt and notes.txt are such a pair; a
// hardlink made after the commit reproduces it on any filesystem.
func TestRemoveStaleFiles_AliasOfNewComponentKept(t *testing.T) {
	dest := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dest, "new.txt"), []byte("2"), 0o600))
	require.NoError(t, os.Link(filepath.Join(dest, "new.txt"), filepath.Join(dest, "old.txt")))
	require.NoError(t, os.WriteFile(filepath.Join(dest, "gone.txt"), []byte("1"), 0o600))
	previous := &Manifest{Components: []Component{{Path: "old.txt"}, {Path: "gone.txt"}}}
	next := &Manifest{Components: []Component{{Path: "new.txt"}}}

	removed, kept, err := removeStaleFiles(dest, previous, next)
	require.NoError(t, err)
	assert.Equal(t, []string{"gone.txt"}, removed)
	require.Len(t, kept, 1)
	assert.Contains(t, kept[0], "old.txt (same file as a component")
	b, err := os.ReadFile(filepath.Join(dest, "new.txt"))
	require.NoError(t, err, "the new component must survive cleanup")
	assert.Equal(t, "2", string(b))
}

// TestImport_StaleCaseRenameKeepsNewFile is the case-insensitive filesystem form of the test
// above, end to end through Import; it skips where the filesystem distinguishes case.
func TestImport_StaleCaseRenameKeepsNewFile(t *testing.T) {
	probe := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(probe, "Probe"), nil, 0o600))
	if _, err := os.Stat(filepath.Join(probe, "probe")); err != nil {
		t.Skip("filesystem is case-sensitive: NOTES.txt and notes.txt are different files here")
	}
	dest := t.TempDir()
	res, err := importV1ThenV2(t, dest, map[string]string{"NOTES.txt": "1"}, map[string]string{"notes.txt": "2"}, func() {})
	require.NoError(t, err)
	assert.Empty(t, res.StaleRemoved)
	b, err := os.ReadFile(filepath.Join(dest, "notes.txt"))
	require.NoError(t, err)
	assert.Equal(t, "2", string(b))
}

// TestImport_StaleUnderMovedParentIsKeptNotWedged: when the parent of a stale path became a
// symlink to elsewhere or a regular file, the import still completes (marker advances), the
// path is reported as kept and nothing outside dest is touched.
func TestImport_StaleUnderMovedParentIsKeptNotWedged(t *testing.T) {
	for name, replace := range map[string]func(t *testing.T, parent string){
		"parent symlinked outside": func(t *testing.T, parent string) {
			outside := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(outside, "x"), []byte("outside"), 0o600))
			require.NoError(t, os.RemoveAll(parent))
			require.NoError(t, os.Symlink(outside, parent))
		},
		"parent is now a file": func(t *testing.T, parent string) {
			require.NoError(t, os.RemoveAll(parent))
			require.NoError(t, os.WriteFile(parent, []byte("f"), 0o600))
		},
	} {
		t.Run(name, func(t *testing.T) {
			dest := t.TempDir()
			parent := filepath.Join(dest, "old")
			res, err := importV1ThenV2(t, dest, map[string]string{"old/x": "1", "a": "1"}, map[string]string{"a": "2"},
				func() { replace(t, parent) })
			require.NoError(t, err, "cleanup trouble must not fail a committed import")
			v, _, _ := PersistedInstalledVersion(dest)
			assert.Equal(t, "v1.1.0", v)
			assert.Empty(t, res.StaleRemoved)
			if fi, lerr := os.Lstat(parent); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
				b, rerr := os.ReadFile(filepath.Join(parent, "x"))
				require.NoError(t, rerr, "a file reached through a symlinked parent is never removed")
				assert.Equal(t, "outside", string(b))
				require.Len(t, res.StaleKept, 1)
			}
		})
	}
}

// TestImport_ResumesAfterCrashBetweenRecordAndMarker: an import interrupted after writing the
// new record but before the marker is finished by re-running the same bundle.
func TestImport_ResumesAfterCrashBetweenRecordAndMarker(t *testing.T) {
	dest := t.TempDir()
	priv := fixedTestKey()
	_, err := importV1ThenV2(t, dest, map[string]string{"a": "1", "old": "1"}, map[string]string{"a": "2"}, func() {})
	require.NoError(t, err)
	// The crash came after the record: the marker and the external record still say v1.0.0.
	require.NoError(t, writeInstalledVersion(dest, "v1.0.0"))
	require.NoError(t, writeExternalInstallState(dest, "v1.0.0"))

	raw, reg := signedBundleWithKey(t, priv, map[string]string{"a": "2"}, "v1.1.0", "k", "")
	_, err = Import(bytes.NewReader(raw), reg, dest, ImportOptions{ServerVariant: VariantStandard})
	require.NoError(t, err)
	v, _, _ := PersistedInstalledVersion(dest)
	assert.Equal(t, "v1.1.0", v)

	// A different bundle is still refused against the mismatched record.
	require.NoError(t, writeInstalledVersion(dest, "v1.0.0"))
	require.NoError(t, writeExternalInstallState(dest, "v1.0.0"))
	raw, reg = signedBundleWithKey(t, priv, map[string]string{"a": "3"}, "v1.2.0", "k", "")
	_, err = Import(bytes.NewReader(raw), reg, dest, ImportOptions{ServerVariant: VariantStandard})
	require.ErrorIs(t, err, ErrPreviousManifest)
}

// TestImport_RecordTempNeverWritesThroughPlantedLink: a hardlink planted at the record's temp
// name does not get the record written through it.
func TestImport_RecordTempNeverWritesThroughPlantedLink(t *testing.T) {
	root := t.TempDir()
	dest := filepath.Join(root, "dest")
	victim := filepath.Join(root, "victim")
	require.NoError(t, os.WriteFile(victim, []byte("precious"), 0o644))
	_, err := importV1ThenV2(t, dest, map[string]string{"a": "1"}, map[string]string{"a": "2"}, func() {
		require.NoError(t, os.Link(victim, filepath.Join(dest, manifestRecordName+".tmp")))
	})
	require.NoError(t, err)
	b, err := os.ReadFile(victim)
	require.NoError(t, err)
	assert.Equal(t, "precious", string(b))
	fi, err := os.Stat(victim)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), fi.Mode().Perm())
}

// TestImport_PreviousRecordWithUncleanPathRefused: a validly signed record listing a path the
// bundle rules reject is refused before anything is staged.
func TestImport_PreviousRecordWithUncleanPathRefused(t *testing.T) {
	dest := t.TempDir()
	priv := fixedTestKey()
	_, err := importV1ThenV2(t, dest, map[string]string{"a": "1"}, map[string]string{"a": "2"}, func() {})
	require.NoError(t, err)
	for _, p := range []string{"../x", "a/../b", "/etc/passwd", installedVersionMarker} {
		m := &Manifest{Format: ManifestFormat, Product: Product, ServerVariant: VariantStandard, Version: "v1.1.0", KeyID: "k", ReleasedAt: time.Unix(1_700_000_000, 0),
			Components: []Component{{Path: p, SHA256: strings.Repeat("0", 64)}}}
		mb, err := m.MarshalCanonical()
		require.NoError(t, err)
		sig, err := Sign(m, priv)
		require.NoError(t, err)
		_, err = writeManifestRecord(dest, mb, sig)
		require.NoError(t, err)
		raw, reg := signedBundleWithKey(t, priv, map[string]string{"a": "3"}, "v1.2.0", "k", "")
		_, err = Import(bytes.NewReader(raw), reg, dest, ImportOptions{ServerVariant: VariantStandard})
		require.ErrorIs(t, err, ErrPreviousManifest, p)
	}
}

// TestImport_StaleUnderInRootSymlinkKept: os.Root follows a symlink that stays inside dest, so
// a parent replaced by such a link is checked explicitly; the file it reaches is kept.
func TestImport_StaleUnderInRootSymlinkKept(t *testing.T) {
	dest := t.TempDir()
	res, err := importV1ThenV2(t, dest, map[string]string{"charts/old.tgz": "1", "a": "1"}, map[string]string{"a": "2"}, func() {
		archive := filepath.Join(dest, "charts-archive")
		require.NoError(t, os.Rename(filepath.Join(dest, "charts"), archive))
		require.NoError(t, os.Symlink("charts-archive", filepath.Join(dest, "charts")))
	})
	require.NoError(t, err)
	assert.Empty(t, res.StaleRemoved)
	require.Len(t, res.StaleKept, 1)
	assert.Contains(t, res.StaleKept[0], "parent charts is not a real directory")
	_, err = os.Stat(filepath.Join(dest, "charts-archive", "old.tgz"))
	require.NoError(t, err, "a file reached through an in-root symlinked parent is never removed")
}

// TestImport_PartialCommitIsAfterCommit: a failure while moving components into place, after
// some have moved, is ErrAfterCommit (the destination changed), and re-running the same
// import completes it.
func TestImport_PartialCommitIsAfterCommit(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions, so the rename cannot be made to fail")
	}
	dest := t.TempDir()
	priv := fixedTestKey()
	locked := filepath.Join(dest, "z")
	_, err := importV1ThenV2(t, dest, map[string]string{"a": "1", "z/x": "1"}, map[string]string{"a": "2", "z/x": "2"}, func() {
		require.NoError(t, os.Chmod(locked, 0o500))
	})
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	require.ErrorIs(t, err, ErrAfterCommit)

	require.NoError(t, os.Chmod(locked, 0o700))
	raw, reg := signedBundleWithKey(t, priv, map[string]string{"a": "2", "z/x": "2"}, "v1.1.0", "k", "")
	_, err = Import(bytes.NewReader(raw), reg, dest, ImportOptions{ServerVariant: VariantStandard})
	require.NoError(t, err)
	b, err := os.ReadFile(filepath.Join(dest, "z", "x"))
	require.NoError(t, err)
	assert.Equal(t, "2", string(b))
}
