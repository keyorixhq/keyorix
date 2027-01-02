package crypto

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/secretenv"
)

// The other key-material readers a systemd credential can feed follow the same
// exception: KEYORIX_MASTER_PASSWORD_FILE and every other LookupChecked
// <NAME>_FILE, and the Shamir share files, both under the held-group rule of
// secretenv.CheckInfo (the file KEK provider is in systemd_credential_test.go).
// The process is made to hold no group of the file, as under systemd (group root).
func TestSystemdCredential_OtherKeyMaterialReaders(t *testing.T) {
	const notHeld = 987654
	kek := testKEK()

	t.Run("KEYORIX_MASTER_PASSWORD_FILE-style variable", func(t *testing.T) {
		for _, where := range []string{"in", "outside"} {
			credDir, file := credLayout(t, []byte("TOPSECRET\n"), 0o440, 0o500)
			if where == "outside" {
				credDir = t.TempDir()
			}
			t.Setenv(credentialsDirEnv, credDir)
			t.Setenv("KX_CRED_PASS", "")
			t.Setenv("KX_CRED_PASS_FILE", file)
			restoreG := secretenv.OverrideProcessGroupsForTest(notHeld)
			restore := secretenv.OverrideOwnershipForTest(0, 1001)
			got, err := ResolvePassphrase(PassphraseSource{}, "KX_CRED_PASS")
			restore()
			restoreG()
			if where == "in" {
				require.NoError(t, err)
				assert.Equal(t, "TOPSECRET", string(got))
				continue
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), "group-readable by a group the process does not belong to")
		}
	})

	t.Run("Shamir share files", func(t *testing.T) {
		shares, err := SplitKEK(kek, 3, 2)
		require.NoError(t, err)
		commitmentHex := hex.EncodeToString(CommitKEK(kek))
		for _, where := range []string{"in", "outside"} {
			credDir := t.TempDir()
			files := []string{filepath.Join(credDir, "share-1"), filepath.Join(credDir, "share-2")}
			for i, f := range files {
				require.NoError(t, os.WriteFile(f, []byte(hex.EncodeToString(shares[i])), 0o600))
				require.NoError(t, os.Chmod(f, 0o440))
			}
			require.NoError(t, os.Chmod(credDir, 0o500))
			shareDir := credDir
			t.Cleanup(func() { _ = os.Chmod(shareDir, 0o700) })
			if where == "outside" {
				credDir = t.TempDir()
			}
			t.Setenv(credentialsDirEnv, credDir)
			restoreG := secretenv.OverrideProcessGroupsForTest(notHeld)
			restore := secretenv.OverrideOwnershipForTest(0, 1001)
			got, err := NewShamirKeyProvider(files, nil, commitmentHex).KEK()
			restore()
			restoreG()
			if where == "in" {
				require.NoError(t, err)
				assert.Equal(t, kek, got)
				continue
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), "group-readable by a group the process does not belong to")
		}
	})
}
