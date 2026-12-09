package admin

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

// sheetTestDirs is a config whose every data file sits in its own directory,
// keyed by what the directory holds.
func sheetTestDirs(t *testing.T) (*config.Config, map[string]string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	dirs := map[string]string{}
	for _, name := range []string{"config", "database", "dek", "salt", "kek-file", "wrapped-kek", "http-tls", "grpc-tls", "byo-tls", "metrics-token", "cert-cache"} {
		dirs[name] = filepath.Join(root, name)
		require.NoError(t, os.Mkdir(dirs[name], 0o700))
	}
	orig := configPathFlag
	t.Cleanup(func() { configPathFlag = orig })
	configPathFlag = filepath.Join(dirs["config"], "keyorix.yaml")

	cfg := &config.Config{}
	cfg.Storage.Database.Path = filepath.Join(dirs["database"], "keyorix.db")
	cfg.Storage.Encryption.DEKPath = filepath.Join(dirs["dek"], "dek.key")
	cfg.Storage.Encryption.SaltPath = filepath.Join(dirs["salt"], "kek.salt")
	cfg.Storage.Encryption.KeyProvider.FilePath = filepath.Join(dirs["kek-file"], "kek")
	cfg.Storage.Encryption.KeyProvider.WrappedKeyPath = filepath.Join(dirs["wrapped-kek"], "kek.wrapped")
	cfg.Server.HTTP.TLS.CertFile = filepath.Join(dirs["http-tls"], "server.crt")
	cfg.Server.GRPC.TLS.KeyFile = filepath.Join(dirs["grpc-tls"], "server.key")
	cfg.Server.Certificates.BYO.CertFile = filepath.Join(dirs["byo-tls"], "byo.crt")
	cfg.Server.HTTP.MetricsTokenFile = filepath.Join(dirs["metrics-token"], "token")
	cfg.Server.HTTP.TLS.CertCacheDir = dirs["cert-cache"]
	return cfg, dirs
}

func TestWriteRecoverySheet_RefusesDataDirectories(t *testing.T) {
	cfg, dirs := sheetTestDirs(t)
	dataDirs := recoverySheetDataDirs(cfg)
	for name, dir := range dirs {
		t.Run(name, func(t *testing.T) {
			for _, path := range []string{filepath.Join(dir, "sheet.txt"), filepath.Join(dir, "sub", "sheet.txt")} {
				require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
				_, err := writeRecoverySheet(path, dataDirs, []byte("key"))
				require.Error(t, err, path)
				assert.Contains(t, err.Error(), "inside the server's data directory")
				requireGone(t, path)
			}
		})
	}
	t.Run("symlink into the database directory", func(t *testing.T) {
		link := filepath.Join(t.TempDir(), "usb")
		require.NoError(t, os.Symlink(dirs["database"], link))
		_, err := writeRecoverySheet(filepath.Join(link, "sheet.txt"), dataDirs, []byte("key"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "inside the server's data directory")
		requireGone(t, filepath.Join(dirs["database"], "sheet.txt"))
	})
	t.Run("relative data path counts against the working directory", func(t *testing.T) {
		work, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)
		chdirTest(t, work)
		require.NoError(t, os.Mkdir("certs", 0o700))
		rel := &config.Config{}
		rel.Server.HTTP.TLS.CertFile = "certs/server.crt"
		_, err = writeRecoverySheet("certs/sheet.txt", recoverySheetDataDirs(rel), []byte("key"))
		require.Error(t, err)
		requireGone(t, filepath.Join(work, "certs", "sheet.txt"))
	})
}

func TestWriteRecoverySheet_Cases(t *testing.T) {
	content := []byte("KEYORIX ADMIN RECOVERY SHEET\n")
	cases := []struct {
		name    string
		setup   func(t *testing.T, path string) // prepares the target before the write
		wantErr string
	}{
		{name: "new file outside the data directories"},
		{name: "existing file", wantErr: "exists", setup: func(t *testing.T, path string) {
			require.NoError(t, os.WriteFile(path, []byte("keep me"), 0o600))
		}},
		{name: "FIFO", wantErr: "exists", setup: func(t *testing.T, path string) {
			require.NoError(t, syscall.Mkfifo(path, 0o600))
		}},
		{name: "dangling symlink", wantErr: "exists", setup: func(t *testing.T, path string) {
			require.NoError(t, os.Symlink(filepath.Join(filepath.Dir(path), "elsewhere"), path))
		}},
		{name: "unwritable directory", wantErr: "permission denied", setup: func(t *testing.T, path string) {
			if os.Geteuid() == 0 {
				t.Skip("root writes into a 0500 directory")
			}
			require.NoError(t, os.Chmod(filepath.Dir(path), 0o500))
			t.Cleanup(func() { _ = os.Chmod(filepath.Dir(path), 0o700) })
		}},
		{name: "missing directory", wantErr: "no such file"},
		{name: "read-back mismatch", wantErr: "differs from what was written; the file was deleted", setup: func(t *testing.T, _ string) {
			orig := readBackRecoverySheet
			t.Cleanup(func() { readBackRecoverySheet = orig })
			readBackRecoverySheet = func(string) ([]byte, error) { return []byte("KEYORIX ADMIN RECOVERY SHEEX\n"), nil }
		}},
		{name: "read-back error", wantErr: "media gone; the file was deleted", setup: func(t *testing.T, _ string) {
			orig := readBackRecoverySheet
			t.Cleanup(func() { readBackRecoverySheet = orig })
			readBackRecoverySheet = func(string) ([]byte, error) { return nil, errors.New("media gone") }
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sheetTestDirs(t) // points the config path at a directory of its own
			dataDirs := recoverySheetDataDirs(&config.Config{})
			dir, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			path := filepath.Join(dir, "sheet.txt")
			if tc.name == "missing directory" {
				path = filepath.Join(dir, "absent", "sheet.txt")
			}
			if tc.setup != nil {
				tc.setup(t, path)
			}
			before, _ := os.Lstat(path)
			got, err := writeRecoverySheet(path, dataDirs, content)
			if tc.wantErr == "" {
				require.NoError(t, err)
				assert.Equal(t, path, got)
				info, err := os.Lstat(path)
				require.NoError(t, err)
				assert.True(t, info.Mode().IsRegular())
				assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
				body, err := os.ReadFile(path) // #nosec G304 -- test file
				require.NoError(t, err)
				assert.Equal(t, content, body)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
			if before == nil {
				requireGone(t, path)
				return
			}
			after, err := os.Lstat(path)
			require.NoError(t, err, "a name that existed before was removed")
			assert.True(t, os.SameFile(before, after), "the existing %s was replaced", tc.name)
			assert.Equal(t, before.Mode(), after.Mode())
		})
	}
}

// Under a permissive umask the sheet is still 0600.
func TestWriteRecoverySheet_ModeIgnoresUmask(t *testing.T) {
	old := syscall.Umask(0)
	t.Cleanup(func() { syscall.Umask(old) })
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	path, err := writeRecoverySheet(filepath.Join(dir, "sheet.txt"), nil, []byte("x"))
	require.NoError(t, err)
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

// A directory taken from a *_FILE secret's path is refused but never named: a
// relative X_FILE value may be the secret itself (secretenv's F4 rule).
func TestWriteRecoverySheet_SecretFileDirNotEchoed(t *testing.T) {
	work, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	chdirTest(t, work)
	orig := configPathFlag
	t.Cleanup(func() { configPathFlag = orig })
	configPathFlag = filepath.Join(t.TempDir(), "keyorix.yaml")
	const secretish = "Zq7pretendSecret"
	require.NoError(t, os.Mkdir(secretish, 0o700))
	t.Setenv("KEYORIX_DB_PASSWORD_FILE", secretish+"/pw")

	_, err = writeRecoverySheet(filepath.Join(secretish, "sheet.txt"), recoverySheetDataDirs(&config.Config{}), []byte("key"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "inside the server's data directory "+secretFileDirName)
	// The one occurrence is the path the operator typed, not the secret's.
	assert.Equal(t, 1, strings.Count(err.Error(), secretish), err.Error())
	requireGone(t, filepath.Join(work, secretish, "sheet.txt"))
}
