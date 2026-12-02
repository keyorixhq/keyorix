package bundleverify

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/trust"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tamperedLastBundle builds a bundle whose manifest and signature are valid for files, but in
// which the LAST component in stream order carries one flipped byte (same length), the shape of
// a damaged checksums.txt in a release bundle: every component before it verifies on its own.
func tamperedLastBundle(t *testing.T, version string, files [][2]string) ([]byte, *trust.KeyRegistry) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	src := map[string]string{}
	for _, f := range files {
		src[f[0]] = f[1]
	}
	dir := srcDirWith(t, src)
	m, err := BuildManifest(dir, version, "update-stage", "", time.Unix(1_700_000_000, 0))
	require.NoError(t, err)
	sig, err := Sign(m, priv)
	require.NoError(t, err)
	manifestBytes, err := m.MarshalCanonical()
	require.NoError(t, err)

	streamed := append([][2]string(nil), files...)
	last := []byte(streamed[len(streamed)-1][1])
	last[0] ^= 1
	streamed[len(streamed)-1][1] = string(last)
	raw := writeRawBundle(t, manifestBytes, sig, streamed)

	reg := trust.NewRegistry()
	require.NoError(t, reg.Add(trust.PurposeUpdate, "update-stage", pub))
	return raw, reg
}

// TestExtract_BadLastComponent_LeavesDestEmpty is issue #4893: the components before the bad
// one verified, but none of them may be left in --dest when the bundle is refused.
func TestExtract_BadLastComponent_LeavesDestEmpty(t *testing.T) {
	raw, reg := tamperedLastBundle(t, "v1.0.0", [][2]string{
		{"bin/keyorix-server-airgap_linux_amd64", "server-bytes"},
		{"bin/keyorix_linux_amd64", "cli-bytes"},
		{"checksums.txt", "aaaa  keyorix_linux_amd64\n"},
	})
	dest := t.TempDir()
	_, err := Extract(bytes.NewReader(raw), reg, dest, "")
	require.ErrorIs(t, err, ErrDigestMismatch)
	assertDirEmpty(t, dest)
}

// A refusal must not touch what an earlier good import left: files and marker stay as they were.
func TestExtract_BadLastComponent_LeavesEarlierImportUntouched(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	reg := trust.NewRegistry()
	require.NoError(t, reg.Add(trust.PurposeUpdate, "update-stage", pub))
	build := func(version string, files map[string]string) []byte {
		dir := srcDirWith(t, files)
		m, err := BuildManifest(dir, version, "update-stage", "", time.Unix(1_700_000_000, 0))
		require.NoError(t, err)
		sig, err := Sign(m, priv)
		require.NoError(t, err)
		var buf bytes.Buffer
		require.NoError(t, WriteBundle(&buf, dir, m, sig))
		return buf.Bytes()
	}
	dest := t.TempDir()
	_, err = Extract(bytes.NewReader(build("v1.0.0", map[string]string{"bin/a": "one", "z.txt": "zzzz"})), reg, dest, "")
	require.NoError(t, err)

	// v2 manifest signed by the same key, but its last component is damaged in transit.
	dir := srcDirWith(t, map[string]string{"bin/a": "two", "z.txt": "yyyy"})
	m, err := BuildManifest(dir, "v2.0.0", "update-stage", "", time.Unix(1_700_000_000, 0))
	require.NoError(t, err)
	sig, err := Sign(m, priv)
	require.NoError(t, err)
	mb, err := m.MarshalCanonical()
	require.NoError(t, err)
	bad := writeRawBundle(t, mb, sig, [][2]string{{"bin/a", "two"}, {"z.txt", "xyyy"}})

	_, err = Extract(bytes.NewReader(bad), reg, dest, "")
	require.ErrorIs(t, err, ErrDigestMismatch)

	got, rerr := os.ReadFile(filepath.Join(dest, "bin", "a"))
	require.NoError(t, rerr)
	assert.Equal(t, "one", string(got), "a refused import must not overwrite an earlier staged file")
	v, ok, perr := PersistedInstalledVersion(dest)
	require.NoError(t, perr)
	assert.True(t, ok)
	assert.Equal(t, "v1.0.0", v)
	assertNoStageLeftovers(t, dest)
}

// A refusal found after the last component (damaged gzip trailer) also leaves dest empty.
func TestExtract_DamagedTail_LeavesDestEmpty(t *testing.T) {
	raw, reg, _ := signedBundle(t, map[string]string{"bin/a": "aaaa", "bin/b": "bbbb"}, "v1.0.0", "update-stage", "")
	raw[len(raw)-5] ^= 0xff // inside the CRC-32 / length trailer
	dest := t.TempDir()
	_, err := Extract(bytes.NewReader(raw), reg, dest, "")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrDamagedTail), "got %v", err)
	assertDirEmpty(t, dest)
}

func TestExtract_Success_LeavesNoStageDirectory(t *testing.T) {
	raw, reg, _ := signedBundle(t, map[string]string{"bin/a": "aaaa", "images/b.tar": "bbbb"}, "v1.0.0", "update-stage", "")
	dest := t.TempDir()
	_, err := Extract(bytes.NewReader(raw), reg, dest, "")
	require.NoError(t, err)
	assertNoStageLeftovers(t, dest)
}

// A stage directory left by a killed import is not "staged content": the next import must not
// refuse the destination for it.
func TestExtract_StaleStageDirectoryDoesNotBlockFirstInstall(t *testing.T) {
	raw, reg, _ := signedBundle(t, map[string]string{"bin/a": "aaaa"}, "v1.0.0", "update-stage", "")
	dest := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dest, ".kxbundle-stage-stale", "bin"), 0o700))
	_, err := Extract(bytes.NewReader(raw), reg, dest, "")
	require.NoError(t, err)
}

func assertNoStageLeftovers(t *testing.T, dest string) {
	t.Helper()
	entries, err := os.ReadDir(dest)
	require.NoError(t, err)
	for _, e := range entries {
		assert.NotContains(t, e.Name(), "kxbundle-stage", "stage directory left behind")
	}
}
