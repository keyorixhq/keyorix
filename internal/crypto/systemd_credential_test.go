package crypto

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/secretenv"
)

// EDGE-BOOT-FIX-1: systemd hands a non-root service (User=) its LoadCredential=
// file as root-owned, mode 0440, group root, readable through an ACL entry.
// --passphrase-file refused it ("group- or world-readable (mode 0440)") and the
// shipped unit never started. The exception is narrow: root owner, no group write
// or execute bit, nothing for others, directly inside a root-owned
// $CREDENTIALS_DIRECTORY that nobody else can write.
//
// The test cannot chown to root, so it uses secretenv's ownership hook: every
// file and directory reports owner fileUID and the process runs as uid 1001.

const credName = "master-password"

// credentialsDirEnv is secretenv.CredentialsDirEnv, spelled out so the
// --passphrase-file tests also compile against a tree without it (red proof).
const credentialsDirEnv = "CREDENTIALS_DIRECTORY"

// credLayout builds a credential directory with one file in it, and returns the
// directory and the file. The directory gets dirMode after the file is written.
func credLayout(t *testing.T, content []byte, fileMode, dirMode os.FileMode) (dir, file string) {
	t.Helper()
	dir = t.TempDir()
	file = filepath.Join(dir, credName)
	require.NoError(t, os.WriteFile(file, content, 0o600))
	require.NoError(t, os.Chmod(file, fileMode))
	require.NoError(t, os.Chmod(dir, dirMode))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) // runs before TempDir's removal
	return dir, file
}

func TestReadPassphraseFile_SystemdCredential(t *testing.T) {
	type layout struct {
		fileUID  int
		fileMode os.FileMode
		dirMode  os.FileMode
		// where: "in" (directly inside $CREDENTIALS_DIRECTORY), "sub" (one level
		// below it), "outside" (the variable names another directory), "unset",
		// "relative" (the variable holds a relative path).
		where string
	}
	cases := []struct {
		name   string
		l      layout
		accept bool
	}{
		{"root 0440 in the credential directory (what systemd does)", layout{0, 0o440, 0o500, "in"}, true},
		{"root 0440, directory 0550 (ACL mask shown)", layout{0, 0o440, 0o550, "in"}, true},
		{"root 0400 in the credential directory", layout{0, 0o400, 0o500, "in"}, true},
		{"root 0640 in the credential directory", layout{0, 0o640, 0o500, "in"}, true},
		{"root 0444: others may read", layout{0, 0o444, 0o500, "in"}, false},
		{"root 0460: group may write", layout{0, 0o460, 0o500, "in"}, false},
		{"root 0450: group execute bit", layout{0, 0o450, 0o500, "in"}, false},
		{"running user 0440 in the credential directory", layout{1001, 0o440, 0o500, "in"}, false},
		{"third uid 0440 in the credential directory", layout{1000, 0o440, 0o500, "in"}, false},
		{"root 0440, directory group-writable", layout{0, 0o440, 0o770, "in"}, false},
		{"root 0440, directory other-writable", layout{0, 0o440, 0o702, "in"}, false},
		{"root 0440 one level below the credential directory", layout{0, 0o440, 0o500, "sub"}, false},
		{"root 0440, CREDENTIALS_DIRECTORY names another directory", layout{0, 0o440, 0o500, "outside"}, false},
		{"root 0440, CREDENTIALS_DIRECTORY unset", layout{0, 0o440, 0o500, "unset"}, false},
		{"root 0440, CREDENTIALS_DIRECTORY relative", layout{0, 0o440, 0o500, "relative"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var credDir, file string
			switch tc.l.where {
			case "sub":
				credDir = t.TempDir()
				sub, f := credLayout(t, []byte("TOPSECRET\n"), tc.l.fileMode, tc.l.dirMode)
				// Move the layout's directory under credDir: credDir/<sub>/master-password.
				nested := filepath.Join(credDir, "nested")
				require.NoError(t, os.Chmod(sub, 0o700))
				require.NoError(t, os.Rename(sub, nested))
				require.NoError(t, os.Chmod(nested, tc.l.dirMode))
				t.Cleanup(func() { _ = os.Chmod(nested, 0o700) })
				file = filepath.Join(nested, filepath.Base(f))
			default:
				credDir, file = credLayout(t, []byte("TOPSECRET\n"), tc.l.fileMode, tc.l.dirMode)
			}
			switch tc.l.where {
			case "outside":
				t.Setenv(credentialsDirEnv, t.TempDir())
			case "unset":
				t.Setenv(credentialsDirEnv, "")
			case "relative":
				t.Chdir(filepath.Dir(credDir))
				t.Setenv(credentialsDirEnv, filepath.Base(credDir))
			default:
				t.Setenv(credentialsDirEnv, credDir)
			}
			restore := secretenv.OverrideOwnershipForTest(tc.l.fileUID, 1001)
			got, err := ResolvePassphrase(PassphraseSource{FilePath: file}, "KX_UNUSED")
			restore()
			if tc.accept {
				require.NoError(t, err)
				assert.Equal(t, "TOPSECRET", string(got))
				return
			}
			require.Error(t, err, "must stay refused")
			assert.Nil(t, got)
			assert.Contains(t, err.Error(), "--passphrase-file")
			assert.NotContains(t, err.Error(), "TOPSECRET")
		})
	}
}

// A symlink in the credential directory is refused: --passphrase-file opens with
// O_NOFOLLOW, and the entry must be the opened file itself.
func TestReadPassphraseFile_SystemdCredentialSymlinkRefused(t *testing.T) {
	target := filepath.Join(t.TempDir(), "elsewhere")
	require.NoError(t, os.WriteFile(target, []byte("TOPSECRET\n"), 0o600))
	require.NoError(t, os.Chmod(target, 0o440))
	credDir := t.TempDir()
	link := filepath.Join(credDir, credName)
	require.NoError(t, os.Symlink(target, link))
	require.NoError(t, os.Chmod(credDir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(credDir, 0o700) })
	t.Setenv(credentialsDirEnv, credDir)
	defer secretenv.OverrideOwnershipForTest(0, 1001)()
	got, err := ResolvePassphrase(PassphraseSource{FilePath: link}, "KX_UNUSED")
	require.Error(t, err)
	assert.Nil(t, got)
}

// The file KEK provider (storage.encryption.key_provider: file) has the same
// owner-only mode rule as --passphrase-file and the same exception.
func TestFileKeyProvider_SystemdCredential(t *testing.T) {
	kek := testKEK()
	for _, where := range []string{"in", "outside"} {
		credDir, file := credLayout(t, kek, 0o440, 0o500)
		if where == "outside" {
			credDir = t.TempDir()
		}
		t.Setenv(credentialsDirEnv, credDir)
		restore := secretenv.OverrideOwnershipForTest(0, 1001)
		got, err := NewFileKeyProvider(file).KEK()
		restore()
		if where == "in" {
			require.NoError(t, err)
			assert.Equal(t, kek, got)
			continue
		}
		require.Error(t, err)
		assert.Contains(t, err.Error(), "mode 440")
	}
}
