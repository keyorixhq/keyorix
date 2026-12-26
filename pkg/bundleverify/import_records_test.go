package bundleverify

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeTestManifestRecord writes a signed manifest record for version into dest, as an
// import of that version would have.
func writeTestManifestRecord(t *testing.T, dest string, priv ed25519.PrivateKey, version, keyID string) {
	t.Helper()
	m := &Manifest{Format: ManifestFormat, Product: Product, ServerVariant: VariantStandard, Version: version, KeyID: keyID, ReleasedAt: time.Unix(1_700_000_000, 0)}
	b, err := m.MarshalCanonical()
	require.NoError(t, err)
	sig, err := Sign(m, priv)
	require.NoError(t, err)
	_, err = writeManifestRecord(dest, b, sig)
	require.NoError(t, err)
}

// TestImport_PreviousManifestMustVerify: with a prior import recorded in dest, the import is
// refused before anything is staged when that import's signed manifest record is missing,
// corrupt, signed by an untrusted key, or names a version other than the marker's.
func TestImport_PreviousManifestMustVerify(t *testing.T) {
	priv := fixedTestKey()
	_, otherPriv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	recordPath := func(dest string) string { return filepath.Join(dest, manifestRecordName) }

	cases := map[string]func(t *testing.T, dest string){
		"missing": func(t *testing.T, dest string) { require.NoError(t, os.Remove(recordPath(dest))) },
		"not json": func(t *testing.T, dest string) {
			require.NoError(t, os.WriteFile(recordPath(dest), []byte("{"), 0o600))
		},
		"bad base64": func(t *testing.T, dest string) {
			require.NoError(t, os.WriteFile(recordPath(dest), []byte(`{"manifest":"!!","signature":""}`), 0o600))
		},
		"untrusted key": func(t *testing.T, dest string) { writeTestManifestRecord(t, dest, otherPriv, "v1.0.0", "k") },
		"tampered manifest": func(t *testing.T, dest string) {
			b, rerr := os.ReadFile(recordPath(dest))
			require.NoError(t, rerr)
			var rec manifestRecord
			require.NoError(t, json.Unmarshal(b, &rec))
			mb, _ := base64.StdEncoding.DecodeString(rec.Manifest)
			rec.Manifest = base64.StdEncoding.EncodeToString(bytes.Replace(mb, []byte("charts/old.tgz"), []byte("charts/../x.tg"), 1))
			b, _ = json.Marshal(&rec)
			require.NoError(t, os.WriteFile(recordPath(dest), b, 0o600))
		},
		"version disagrees with marker": func(t *testing.T, dest string) { writeTestManifestRecord(t, dest, priv, "v0.9.0", "k") },
		"symlinked record": func(t *testing.T, dest string) {
			elsewhere := filepath.Join(t.TempDir(), "rec")
			b, rerr := os.ReadFile(recordPath(dest))
			require.NoError(t, rerr)
			require.NoError(t, os.WriteFile(elsewhere, b, 0o600))
			require.NoError(t, os.Remove(recordPath(dest)))
			require.NoError(t, os.Symlink(elsewhere, recordPath(dest)))
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			dest := t.TempDir()
			v1, reg := signedBundleWithKey(t, priv, map[string]string{"charts/old.tgz": "1", "a": "1"}, "v1.0.0", "k", "")
			_, err := Extract(bytes.NewReader(v1), reg, dest, "")
			require.NoError(t, err)
			mutate(t, dest)

			v2, reg := signedBundleWithKey(t, priv, map[string]string{"a": "2"}, "v1.1.0", "k", "")
			_, err = Extract(bytes.NewReader(v2), reg, dest, "")
			require.ErrorIs(t, err, ErrPreviousManifest)
			b, rerr := os.ReadFile(filepath.Join(dest, "a"))
			require.NoError(t, rerr)
			assert.Equal(t, "1", string(b), "a refused import changes nothing")
			_, serr := os.Stat(filepath.Join(dest, "charts", "old.tgz"))
			assert.NoError(t, serr, "nothing is removed when the previous record is unverifiable")
			v, _, _ := PersistedInstalledVersion(dest)
			assert.Equal(t, "v1.0.0", v)
		})
	}
}

// TestImport_ReportsStaleRemoval: the result lists removed stale files and those kept
// because the path is no longer a regular file.
func TestImport_ReportsStaleRemoval(t *testing.T) {
	priv := fixedTestKey()
	dest := t.TempDir()
	v1, reg := signedBundleWithKey(t, priv, map[string]string{"charts/keyorix-1.tgz": "1", "gone/x": "1", "dir/y": "1", "a": "1"}, "v1.0.0", "k", "")
	_, err := Import(bytes.NewReader(v1), reg, dest, ImportOptions{ServerVariant: VariantStandard})
	require.NoError(t, err)
	require.NoError(t, os.Remove(filepath.Join(dest, "gone", "x")))
	require.NoError(t, os.Remove(filepath.Join(dest, "dir", "y")))
	require.NoError(t, os.Mkdir(filepath.Join(dest, "dir", "y"), 0o750))

	v2, reg := signedBundleWithKey(t, priv, map[string]string{"charts/keyorix-2.tgz": "2", "a": "2"}, "v2.0.0", "k", "")
	res, err := Import(bytes.NewReader(v2), reg, dest, ImportOptions{ServerVariant: VariantStandard})
	require.NoError(t, err)
	assert.Equal(t, []string{"charts/keyorix-1.tgz"}, res.StaleRemoved)
	require.Len(t, res.StaleKept, 1)
	assert.True(t, strings.HasPrefix(res.StaleKept[0], "dir/y (not a regular file"), res.StaleKept[0])
	assert.False(t, res.ReplayFloorOverridden)
}

// TestCleanComponentPath_ReservesImportRecords: a bundle cannot ship a component that would
// overwrite the installed-version marker or the signed manifest record.
func TestCleanComponentPath_ReservesImportRecords(t *testing.T) {
	for _, p := range []string{installedVersionMarker, manifestRecordName, manifestRecordName + ".tmp"} {
		_, err := cleanComponentPath(p)
		require.Error(t, err, p)
	}
}
