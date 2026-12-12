package bundleverify

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestImport_StaleChartRemoved is Fable demo T3 (F-15) as a regression test: importing the
// v0.98.0 layout over v0.97.0 leaves exactly one chart archive, so
// `helm upgrade keyorix charts/keyorix-*.tgz` can only pick the new one. A file the previous
// manifest never listed (an operator's own notes) and a file outside the destination stay.
func TestImport_StaleChartRemoved(t *testing.T) {
	priv := fixedTestKey()
	root := t.TempDir()
	dest := filepath.Join(root, "dest")
	outside := filepath.Join(root, "keyorix-0.97.0.tgz")
	require.NoError(t, os.WriteFile(outside, []byte("not ours"), 0o600))

	v97, reg := signedBundleWithKey(t, priv, map[string]string{
		"charts/keyorix-0.97.0.tgz": "chart 97",
		"images/server.tar":         "image 97",
		"crds/old-only.yaml":        "crd 97",
	}, "v0.97.0", "update-2026", "")
	_, err := Extract(bytes.NewReader(v97), reg, dest, "")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dest, "charts", "operator-notes.txt"), []byte("mine"), 0o600))

	v98, reg := signedBundleWithKey(t, priv, map[string]string{
		"charts/keyorix-0.98.0.tgz": "chart 98",
		"images/server.tar":         "image 98",
	}, "v0.98.0", "update-2026", "")
	_, err = Extract(bytes.NewReader(v98), reg, dest, "")
	require.NoError(t, err)

	charts, err := filepath.Glob(filepath.Join(dest, "charts", "keyorix-*.tgz"))
	require.NoError(t, err)
	require.Equal(t, []string{filepath.Join(dest, "charts", "keyorix-0.98.0.tgz")}, charts,
		"after importing v0.98.0 over v0.97.0, charts/keyorix-*.tgz must match only the new chart")
	_, err = os.Stat(filepath.Join(dest, "crds", "old-only.yaml"))
	require.True(t, os.IsNotExist(err), "a file only the previous manifest listed must be removed, got %v", err)
	b, err := os.ReadFile(filepath.Join(dest, "images", "server.tar"))
	require.NoError(t, err)
	require.Equal(t, "image 98", string(b))
	b, err = os.ReadFile(filepath.Join(dest, "charts", "operator-notes.txt"))
	require.NoError(t, err, "a file no manifest listed must survive")
	require.Equal(t, "mine", string(b))
	b, err = os.ReadFile(outside)
	require.NoError(t, err, "nothing outside the destination is touched")
	require.Equal(t, "not ours", string(b))
}

// TestImport_StaleSymlinkNotFollowed: when a path the previous manifest listed has since
// become a symlink, the cleanup neither follows it nor deletes what it points at.
func TestImport_StaleSymlinkNotFollowed(t *testing.T) {
	priv := fixedTestKey()
	root := t.TempDir()
	dest := filepath.Join(root, "dest")
	target := filepath.Join(root, "precious")
	require.NoError(t, os.WriteFile(target, []byte("keep"), 0o600))

	v1, reg := signedBundleWithKey(t, priv, map[string]string{"charts/old.tgz": "1", "a": "1"}, "v1.0.0", "k", "")
	_, err := Extract(bytes.NewReader(v1), reg, dest, "")
	require.NoError(t, err)
	link := filepath.Join(dest, "charts", "old.tgz")
	require.NoError(t, os.Remove(link))
	require.NoError(t, os.Symlink(target, link))

	v2, reg := signedBundleWithKey(t, priv, map[string]string{"a": "2"}, "v1.1.0", "k", "")
	_, err = Extract(bytes.NewReader(v2), reg, dest, "")
	require.NoError(t, err)
	b, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, "keep", string(b))
	fi, err := os.Lstat(link)
	require.NoError(t, err, "the symlink is reported and kept, not removed")
	require.NotZero(t, fi.Mode()&os.ModeSymlink)
}
