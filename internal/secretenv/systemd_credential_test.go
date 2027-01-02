package secretenv

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// credentialFixture makes the seams report a systemd-like world: the process runs
// as uid 1001 holding only a group the files do not have, every file is owned by
// fileUID and every directory by dirUID.
func credentialFixture(t *testing.T, fileUID, dirUID int) {
	t.Helper()
	oldUID, oldGroups, oldOwner := processUID, processGroups, fileOwner
	processUID = func() int { return 1001 }
	processGroups = func() []int { return []int{987654} }
	fileOwner = func(info os.FileInfo) (int, int, bool) {
		_, gid, ok := oldOwner(info)
		if info.IsDir() {
			return dirUID, gid, ok
		}
		return fileUID, gid, ok
	}
	t.Cleanup(func() { processUID, processGroups, fileOwner = oldUID, oldGroups, oldOwner })
}

// credDir makes a directory holding name (mode fileMode), then gives the
// directory dirMode and points $CREDENTIALS_DIRECTORY at it.
func credDir(t *testing.T, name string, fileMode, dirMode os.FileMode) (dir, file string) {
	t.Helper()
	dir = t.TempDir()
	file = filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(file, []byte("TOPSECRET\n"), 0o600))
	require.NoError(t, os.Chmod(file, fileMode))
	require.NoError(t, os.Chmod(dir, dirMode))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	t.Setenv(CredentialsDirEnv, dir)
	return dir, file
}

func openInfo(t *testing.T, path string) os.FileInfo {
	t.Helper()
	f, info, err := OpenRegular(path, 0)
	require.NoError(t, err)
	_ = f.Close()
	return info
}

func TestIsSystemdCredential(t *testing.T) {
	t.Run("root-owned 0440 in a root-owned 0500 directory", func(t *testing.T) {
		credentialFixture(t, 0, 0)
		_, file := credDir(t, "master-password", 0o440, 0o500)
		info := openInfo(t, file)
		assert.True(t, IsSystemdCredential(info, file))
		require.Error(t, checkInfo(info), "the held-group rule alone refuses it (group root is not held)")
		assert.NoError(t, CheckInfoAt(info, file))
		assert.NoError(t, CheckPermissionsNamed("KX_FILE", file), "the boot permission check accepts it too")
		t.Setenv("KX", "")
		t.Setenv("KX_FILE", file)
		v, found, err := LookupChecked("KX")
		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, "TOPSECRET", v)
	})

	t.Run("directory owned by a non-root user", func(t *testing.T) {
		credentialFixture(t, 0, 1001)
		_, file := credDir(t, "master-password", 0o440, 0o500)
		info := openInfo(t, file)
		assert.False(t, IsSystemdCredential(info, file))
		assert.Error(t, CheckInfoAt(info, file))
		t.Setenv("KX_FILE", file)
		_, _, err := LookupChecked("KX")
		assert.ErrorContains(t, err, "group-readable by a group the process does not belong to")
	})

	t.Run("setgid bit", func(t *testing.T) {
		credentialFixture(t, 0, 0)
		_, file := credDir(t, "master-password", 0o440|os.ModeSetgid, 0o500)
		info := openInfo(t, file)
		if info.Mode()&os.ModeSetgid == 0 {
			t.Skip("this file system dropped the setgid bit on chmod")
		}
		assert.False(t, IsSystemdCredential(info, file))
	})

	// OpenRegular follows symlinks (Kubernetes layout), so an X_FILE path may open
	// a file outside the directory through a link inside it: the entry must be the
	// opened file itself, not a link to it.
	t.Run("symlink in the directory to a root-owned file elsewhere", func(t *testing.T) {
		credentialFixture(t, 0, 0)
		target := filepath.Join(t.TempDir(), "elsewhere")
		require.NoError(t, os.WriteFile(target, []byte("TOPSECRET\n"), 0o600))
		require.NoError(t, os.Chmod(target, 0o440))
		dir := t.TempDir()
		link := filepath.Join(dir, "master-password")
		require.NoError(t, os.Symlink(target, link))
		require.NoError(t, os.Chmod(dir, 0o500))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		t.Setenv(CredentialsDirEnv, dir)
		info := openInfo(t, link)
		assert.False(t, IsSystemdCredential(info, link))
		assert.False(t, IsSystemdCredential(info, target), "and the target is not in the directory")
	})

	// A different file than the one opened, at the same name: the verdict is about
	// the descriptor read, so a file judged elsewhere does not borrow the entry.
	t.Run("info of another root-owned file at the credential's name", func(t *testing.T) {
		credentialFixture(t, 0, 0)
		_, file := credDir(t, "master-password", 0o440, 0o500)
		other := filepath.Join(t.TempDir(), "other")
		require.NoError(t, os.WriteFile(other, []byte("X"), 0o440))
		assert.False(t, IsSystemdCredential(openInfo(t, other), file))
	})

	t.Run("an info without a stat_t", func(t *testing.T) {
		credentialFixture(t, 0, 0)
		_, file := credDir(t, "master-password", 0o440, 0o500)
		info := openInfo(t, file)
		assert.False(t, IsSystemdCredential(fakeInfo{info}, file))
	})
}

type fakeInfo struct{ os.FileInfo }

func (fakeInfo) Sys() any { return nil }
