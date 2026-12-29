// restore_shamir_shares_test.go: `admin restore`'s side of leaving Shamir
// shares out of backups (FABLE-INFOSEC-CLAIMS-1 D-A): it refuses when the
// target lacks a configured share, and skips the share entries an older
// archive carries. The end-to-end test is in backup_shamir_shares_test.go.
package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/backupfmt"
	"github.com/keyorixhq/keyorix/internal/config"
)

// One share of three missing is refused as well: boot requires every
// configured share file, so a restore that skipped the check would install a
// key set the server then refuses to start with.
func TestRefuseMissingShamirShares_OneMissingOrEmpty(t *testing.T) {
	dir := t.TempDir()
	_, shareFiles := writeShamirShares(t, dir)
	cfg := &config.Config{}
	cfg.Storage.Encryption.KeyProvider = config.KeyProviderConfig{Type: "shamir", ShamirShareFiles: shareFiles}
	require.NoError(t, refuseMissingShamirShares(cfg))

	require.NoError(t, os.Remove(shareFiles[1]))
	err := refuseMissingShamirShares(cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "1 of the 3 Shamir share file(s)")
	assert.Contains(t, err.Error(), shareFiles[1])
	assert.NotContains(t, err.Error(), shareFiles[0])

	require.NoError(t, os.WriteFile(shareFiles[1], nil, 0o600))
	require.ErrorContains(t, refuseMissingShamirShares(cfg), shareFiles[1], "an empty share file is not a share")

	cfg.Storage.Encryption.KeyProvider = config.KeyProviderConfig{Type: "password"}
	require.NoError(t, refuseMissingShamirShares(cfg), "no shamir provider, nothing to check")
}

// An archive written before shares were left out still restores: its share
// entries are skipped (not installed), so the key-file set matches the config
// and the target's own shares are used.
func TestWithoutArchivedShamirShares_PreChangeArchive(t *testing.T) {
	cfg := &config.Config{}
	cfg.Storage.Encryption.DEKPath = "dek.key"
	cfg.Storage.Encryption.KeyProvider = config.KeyProviderConfig{Type: "shamir", ShamirShareFiles: []string{"s0", "/abs/s1"}}
	old := []backupfmt.KeyFileEntry{{OriginalPath: "dek.key"}, {OriginalPath: "s0"}, {OriginalPath: "/abs/s1"}}
	target, err := expectedKeyFilePaths(cfg)
	require.NoError(t, err)
	got, err := withoutArchivedShamirShares(cfg, old, target)
	require.NoError(t, err)
	require.Equal(t, []string{"dek.key"}, archivedPaths(got))
	require.Len(t, old, 3, "the signed manifest's own list is not modified")
	require.NoError(t, validateKeyFileSetV2(got, target))
}

// The source host kept its shares at other paths than this host's holders do:
// an archived entry the target does not expect is still skipped when its
// SHA-256 matches a share file in place here. An entry the target expects is
// never skipped, and an unexpected entry matching no share is kept, so the
// 1:1 key-file check still refuses it.
func TestWithoutArchivedShamirShares_PreChangeArchiveOtherSharePaths(t *testing.T) {
	_, shareFiles := writeShamirShares(t, t.TempDir())
	sum := func(p string) string {
		data, err := os.ReadFile(p) // #nosec G304 -- test file
		require.NoError(t, err)
		h := sha256.Sum256(data)
		return hex.EncodeToString(h[:])
	}
	cfg := &config.Config{}
	cfg.Storage.Encryption.DEKPath = "dek.key"
	cfg.Storage.Encryption.KeyProvider = config.KeyProviderConfig{Type: "shamir", ShamirShareFiles: shareFiles}
	target, err := expectedKeyFilePaths(cfg)
	require.NoError(t, err)
	old := []backupfmt.KeyFileEntry{
		{OriginalPath: "dek.key", SHA256: sum(shareFiles[0])},
		{OriginalPath: "/source/share0", SHA256: sum(shareFiles[0])},
		{OriginalPath: "/source/share1", SHA256: strings.ToUpper(sum(shareFiles[1]))},
		{OriginalPath: "/source/share2", SHA256: sum(shareFiles[2])},
	}
	got, err := withoutArchivedShamirShares(cfg, old, target)
	require.NoError(t, err)
	require.Equal(t, []string{"dek.key"}, archivedPaths(got))
	require.NoError(t, validateKeyFileSetV2(got, target))

	foreign := append(slices.Clone(old), backupfmt.KeyFileEntry{OriginalPath: "/source/other", SHA256: strings.Repeat("0", 64)})
	got, err = withoutArchivedShamirShares(cfg, foreign, target)
	require.NoError(t, err)
	require.Equal(t, []string{"dek.key", "/source/other"}, archivedPaths(got))
	require.Error(t, validateKeyFileSetV2(got, target))
}
