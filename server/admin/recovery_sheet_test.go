package admin

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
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
	for _, name := range []string{"config", "database", "dek", "salt", "kek-file", "wrapped-kek", "http-tls", "grpc-tls", "byo-tls", "metrics-token", "cert-cache",
		"shamir", "fallback-shamir", "ca-passphrase", "ca-root-export", "eab", "anchor-publication", "siem-spool", "evidence-output"} {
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
	cfg.Storage.Encryption.KeyProvider.ShamirShareFiles = []string{filepath.Join(dirs["shamir"], "share-1")}
	cfg.Storage.Encryption.KeyProvider.Fallbacks = []config.KeyProviderConfig{{ShamirShareFiles: []string{filepath.Join(dirs["fallback-shamir"], "share-1")}}}
	cfg.Server.Certificates.PrivateCA.RootKeyPassphraseFile = filepath.Join(dirs["ca-passphrase"], "passphrase")
	cfg.Server.Certificates.PrivateCA.RootKeyExportPath = filepath.Join(dirs["ca-root-export"], "root.key.enc")
	cfg.Server.Certificates.ACME.EABHMACKeyFile = filepath.Join(dirs["eab"], "hmac")
	cfg.Audit.AnchorPublication.Dir = dirs["anchor-publication"]
	cfg.Audit.SIEM.SpoolDir = dirs["siem-spool"]
	cfg.EvidenceDelivery.OutputDir = dirs["evidence-output"]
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

// sheetExemptPathFields are the path-typed config fields whose directory may
// hold a recovery sheet: public inputs Keyorix only reads, holding no secret
// and written by no Keyorix process. Every other field must be refused by
// recoverySheetDataDirs.
var sheetExemptPathFields = map[string]string{
	"Server.HTTP.WebAssetsPath":             "the web dashboard's static files, public",
	"Server.GRPC.WebAssetsPath":             "unused by gRPC (HTTP only), same struct",
	"License.Path":                          "the signed licence file, public",
	"Audit.OfflineAnchorPath":               "a signed checkpoint on write-once media the operator chose, public",
	"SSO.Providers[0].SAML.IDPMetadataFile": "the identity provider's public SAML metadata",
}

// sheetPathFieldName matches the Go names of path-typed config fields.
var sheetPathFieldName = regexp.MustCompile(`(Path|File|Files|Dir|Dirs)$`)

// sheetPathField is one path-typed config field and how to point it at a directory.
type sheetPathField struct {
	name string
	set  func(dir string)
}

// collectSheetPathFields walks v and returns every exported string or []string
// field whose name matches sheetPathFieldName. A slice of structs or a pointer
// to a struct gets one element so its fields are reached too; a struct type is
// entered at most twice on one path (KeyProviderConfig.Fallbacks nests itself).
func collectSheetPathFields(v reflect.Value, prefix string, depth map[reflect.Type]int) []sheetPathField {
	var out []sheetPathField
	depth[v.Type()]++
	defer func() { depth[v.Type()]-- }()
	for i := 0; i < v.NumField(); i++ {
		f := v.Type().Field(i)
		if !f.IsExported() {
			continue
		}
		fv, name := v.Field(i), strings.TrimPrefix(prefix+"."+f.Name, ".")
		switch {
		case fv.Kind() == reflect.String && sheetPathFieldName.MatchString(f.Name):
			isDir := strings.HasSuffix(f.Name, "Dir")
			out = append(out, sheetPathField{name, func(dir string) {
				if isDir {
					fv.SetString(dir)
				} else {
					fv.SetString(filepath.Join(dir, "f"))
				}
			}})
		case fv.Kind() == reflect.Slice && fv.Type().Elem().Kind() == reflect.String && sheetPathFieldName.MatchString(f.Name):
			isDir := strings.HasSuffix(f.Name, "Dirs")
			out = append(out, sheetPathField{name, func(dir string) {
				if !isDir {
					dir = filepath.Join(dir, "f")
				}
				fv.Set(reflect.ValueOf([]string{dir}))
			}})
		case fv.Kind() == reflect.Struct:
			out = append(out, collectSheetPathFields(fv, name, depth)...)
		case fv.Kind() == reflect.Pointer && fv.Type().Elem().Kind() == reflect.Struct && depth[fv.Type().Elem()] < 2:
			fv.Set(reflect.New(fv.Type().Elem()))
			out = append(out, collectSheetPathFields(fv.Elem(), name, depth)...)
		case fv.Kind() == reflect.Slice && fv.Type().Elem().Kind() == reflect.Struct && depth[fv.Type().Elem()] < 2:
			fv.Set(reflect.MakeSlice(fv.Type(), 1, 1))
			out = append(out, collectSheetPathFields(fv.Index(0), name+"[0]", depth)...)
		}
	}
	return out
}

// TestRecoverySheetDataDirs_EveryPathField is the class guard behind the
// refused-directory list: every path-typed field of config.Config (by Go name:
// *Path, *File, *Files, *Dir, *Dirs, including inside slices such as the key
// provider fallbacks) is pointed at a directory of its own, and a sheet there
// must be refused unless sheetExemptPathFields names the field with a reason.
// A new path field therefore fails here until someone decides which list it
// belongs to. Not covered: a path held in a field whose name does not end in
// one of those words, or in a map.
func TestRecoverySheetDataDirs_EveryPathField(t *testing.T) {
	sheetTestDirs(t) // points the config path at a directory of its own
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	cfg := &config.Config{}
	fields := collectSheetPathFields(reflect.ValueOf(cfg).Elem(), "", map[reflect.Type]int{})
	require.Greater(t, len(fields), 20, "the walk found too few path fields to be a check")
	dirOf := map[string]string{}
	for i, f := range fields {
		dir := filepath.Join(root, fmt.Sprint(i))
		require.NoError(t, os.Mkdir(dir, 0o700))
		f.set(dir)
		dirOf[f.name] = dir
	}
	dataDirs := recoverySheetDataDirs(cfg)
	for _, f := range fields {
		t.Run(f.name, func(t *testing.T) {
			path := filepath.Join(dirOf[f.name], "sheet.txt")
			_, err := writeRecoverySheet(path, dataDirs, []byte("key"))
			if reason, ok := sheetExemptPathFields[f.name]; ok {
				require.NoError(t, err, "exempt (%s), so the sheet should be written", reason)
				require.NoError(t, os.Remove(path))
				return
			}
			require.Error(t, err, "config field %s: add it to recoverySheetDataDirs, or to sheetExemptPathFields with a reason", f.name)
			assert.Contains(t, err.Error(), "inside the server's data directory")
			requireGone(t, path)
		})
	}
	for name := range sheetExemptPathFields {
		assert.Contains(t, dirOf, name, "sheetExemptPathFields names a field that no longer exists")
	}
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
