// backup_shamir_shares_test.go: `admin backup` never archives the Shamir
// provider's share files, and `admin restore` needs them on the target
// (FABLE-INFOSEC-CLAIMS-1 F1, decision D-A). Not t.Parallel(): the
// end-to-end test mutates package-level cobra flag vars and the working
// directory (see backup_restore_integration_test.go).
package admin

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/backupfmt"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
)

// writeShamirShares splits a fresh KEK 3-of-2 into hex share files in dir.
func writeShamirShares(t *testing.T, dir string) (kek []byte, shareFiles []string) {
	t.Helper()
	kek = make([]byte, crypto.KEKSize)
	_, err := rand.Read(kek)
	require.NoError(t, err)
	shares, err := crypto.SplitKEK(kek, 3, 2)
	require.NoError(t, err)
	for i, s := range shares {
		p := filepath.Join(dir, fmt.Sprintf("share%d", i))
		require.NoError(t, os.WriteFile(p, []byte(hex.EncodeToString(s)), 0o600))
		shareFiles = append(shareFiles, p)
	}
	return kek, shareFiles
}

// The report's red test, kept: a thief holding only the archive's key-file
// entries must not be able to rebuild the KEK. On main before D-A the archive
// carried all three shares and the KEK came back.
func TestClaims_BackupArchive_ShamirShares_ArchiveAloneYieldsKEK(t *testing.T) {
	dir := t.TempDir()
	kek, shareFiles := writeShamirShares(t, dir)
	dek := filepath.Join(dir, "dek.key")
	require.NoError(t, os.WriteFile(dek, []byte("wrapped-dek-placeholder"), 0o600))
	cfg := &config.Config{}
	cfg.Storage.Encryption.Enabled = true
	cfg.Storage.Encryption.DEKPath = dek
	cfg.Storage.Encryption.KeyProvider.Type = "shamir"
	cfg.Storage.Encryption.KeyProvider.ShamirShareFiles = shareFiles
	entries, blobs, err := readKeyFilesForBackup(cfg)
	require.NoError(t, err)
	stolen := t.TempDir()
	var stolenShares []string
	for i, e := range entries {
		require.NotContains(t, shareFiles, e.OriginalPath, "a Shamir share file was archived")
		p := filepath.Join(stolen, fmt.Sprintf("entry%d", i))
		require.NoError(t, os.WriteFile(p, blobs[i], 0o600))
		stolenShares = append(stolenShares, p)
	}
	got, kerr := crypto.NewShamirKeyProvider(stolenShares, nil, "").KEK()
	recovered := kerr == nil && bytes.Equal(got, kek)
	require.False(t, recovered, "the KEK was rebuilt from the backup archive's own key-file entries")
	require.Equal(t, []string{dek}, archivedPaths(entries), "the archive keeps the rest of the key set")
}

func archivedPaths(entries []backupfmt.KeyFileEntry) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.OriginalPath
	}
	return out
}

// A share used only by a shamir FALLBACK is left out too.
func TestReadKeyFilesForBackup_ShamirFallbackSharesNotArchived(t *testing.T) {
	dir := t.TempDir()
	_, shareFiles := writeShamirShares(t, dir)
	dek := filepath.Join(dir, "dek.key")
	wrapped := filepath.Join(dir, "kek.tpm")
	require.NoError(t, os.WriteFile(dek, []byte("d"), 0o600))
	require.NoError(t, os.WriteFile(wrapped, []byte("w"), 0o600))
	cfg := &config.Config{}
	cfg.Storage.Encryption.Enabled = true
	cfg.Storage.Encryption.DEKPath = dek
	cfg.Storage.Encryption.KeyProvider = config.KeyProviderConfig{Type: "tpm", WrappedKeyPath: wrapped,
		Fallbacks: []config.KeyProviderConfig{{Type: "shamir", ShamirShareFiles: shareFiles}}}
	entries, _, err := readKeyFilesForBackup(cfg)
	require.NoError(t, err)
	require.Equal(t, []string{dek, wrapped}, archivedPaths(entries))
}

// writeShamirBackupRestoreConfig is writeBackupRestoreTestConfig for the
// shamir provider, with its shares at absolute paths (held outside the data
// directory, as their holders keep them).
func writeShamirBackupRestoreConfig(t *testing.T, dir, dbPath string, shares []string) string {
	t.Helper()
	cfgPath := filepath.Join(dir, "keyorix.yaml")
	content := fmt.Sprintf(`storage:
  type: local
  database:
    path: %s
  encryption:
    enabled: true
    dek_path: dek.key
    key_provider:
      type: shamir
      shamir_share_files: [%s]
`, dbPath, strings.Join(shares, ", "))
	require.NoError(t, os.WriteFile(cfgPath, []byte(content), 0o600))
	return cfgPath
}

// archiveEntries reads every regular entry of a backup archive.
func archiveEntries(t *testing.T, path string) map[string][]byte {
	t.Helper()
	f, err := os.Open(path) // #nosec G304 -- test-created archive
	require.NoError(t, err)
	defer f.Close() //nolint:errcheck
	gz, err := gzip.NewReader(f)
	require.NoError(t, err)
	tr := tar.NewReader(gz)
	out := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		require.NoError(t, err)
		data, err := io.ReadAll(tr)
		require.NoError(t, err)
		out[hdr.Name] = data
	}
}

// End to end through the real commands: a shamir install's archive holds no
// share bytes; restoring it onto a host without the shares refuses with the
// one clear error before anything is written; with the shares in place the
// restore succeeds and its verify-audit passes.
func TestAdminBackupRestore_ShamirSharesStayWithHolders(t *testing.T) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())

	holders := t.TempDir()
	_, shareFiles := writeShamirShares(t, holders)
	srcDir := t.TempDir()
	chdirTest(t, srcDir)
	encCfg := &config.EncryptionConfig{Enabled: true, DEKPath: "dek.key",
		KeyProvider: config.KeyProviderConfig{Type: "shamir", ShamirShareFiles: shareFiles}}
	require.NoError(t, encryption.NewService(encCfg, srcDir).Initialize(""))

	srcDBPath := filepath.Join(srcDir, "secrets.db")
	configPathFlag = writeShamirBackupRestoreConfig(t, srcDir, srcDBPath, shareFiles)
	srcCfg, err := loadConfig()
	require.NoError(t, err)
	_, err = createStorageClosedAtCleanup(t, srcCfg)
	require.NoError(t, err)
	serveFirstAuditTick(t, srcCfg)

	archivePath := filepath.Join(t.TempDir(), "backup.tar.gz")
	backupOutput = archivePath
	require.NoError(t, runAdminBackup(nil, nil))

	// The live-server key path (Postgres with a running server) stages a copy
	// of the archived key files and unwraps from it: the shares are not in
	// that copy, so the staged config must keep naming the holders' files.
	liveEntries, _, liveKey, _, err := liveKeyMaterial(srcCfg, passphraseFrom(crypto.PassphraseSource{}), nil)
	require.NoError(t, err, "live-server backup must unwrap with the live shares")
	require.NotEmpty(t, liveKey)
	require.Equal(t, []string{"dek.key"}, archivedPaths(liveEntries))

	shareBytes := make([][]byte, len(shareFiles))
	for i, p := range shareFiles {
		shareBytes[i], err = os.ReadFile(p) // #nosec G304 -- test file
		require.NoError(t, err)
	}
	for name, data := range archiveEntries(t, archivePath) {
		for i, sb := range shareBytes {
			assert.False(t, bytes.Contains(data, sb), "archive entry %s holds share file %d", name, i)
		}
	}

	// The target's holders have not put their shares in place yet.
	dstHolders := t.TempDir()
	dstShares := make([]string, len(shareFiles))
	for i, p := range shareFiles {
		dstShares[i] = filepath.Join(dstHolders, filepath.Base(p))
	}
	dstDir := t.TempDir()
	chdirTest(t, dstDir)
	dstDBPath := filepath.Join(dstDir, "secrets.db")
	configPathFlag = writeShamirBackupRestoreConfig(t, dstDir, dstDBPath, dstShares)
	restoreInput = archivePath
	restoreOverwriteExisting = false
	restoreMaxEntryBytes = 0
	restoreMaxTotalBytes = 0

	out, err := captureStdout(t, func() error { return runAdminRestore(nil, nil) })
	require.Error(t, err, "output was:\n%s", out)
	assert.Contains(t, err.Error(), "3 of the 3 Shamir share file(s) this config names")
	assert.Contains(t, err.Error(), "Backup archives do not carry the shares")
	assert.Contains(t, err.Error(), "nothing was changed")
	assert.Contains(t, err.Error(), dstShares[0])
	left, err := os.ReadDir(dstDir)
	require.NoError(t, err)
	var names []string
	for _, e := range left {
		names = append(names, e.Name())
	}
	assert.Equal(t, []string{"keyorix.yaml"}, names, "a refused restore must leave the target as it was")

	for i, p := range dstShares {
		require.NoError(t, os.WriteFile(p, shareBytes[i], 0o600))
	}
	out, err = captureStdout(t, func() error { return runAdminRestore(nil, nil) })
	require.NoError(t, err, "output was:\n%s", out)
	require.Contains(t, out, "verify-audit on the restored database: VALID")
	for i, p := range dstShares {
		got, rerr := os.ReadFile(p) // #nosec G304 -- test file
		require.NoError(t, rerr)
		require.Equal(t, shareBytes[i], got, "restore must not touch the holders' share files")
	}
}

// stagedEncryptionConfig re-roots the archived key files under the staging
// directory but leaves the Shamir share files at the live ones (absolute, so
// a relative share is not looked up under the staged baseDir).
func TestStagedEncryptionConfig_ShamirSharesStayLive(t *testing.T) {
	wd, err := os.Getwd()
	require.NoError(t, err)
	enc := config.EncryptionConfig{DEKPath: "/keys/dek.key", KeyProvider: config.KeyProviderConfig{Type: "tpm",
		WrappedKeyPath: "/keys/kek.tpm",
		Fallbacks:      []config.KeyProviderConfig{{Type: "shamir", ShamirShareFiles: []string{"rel/s0", "/holders/s1"}}}}}
	got := stagedEncryptionConfig(enc, "/stage")
	assert.Equal(t, filepath.Join("/stage", "/keys/dek.key"), got.DEKPath)
	assert.Equal(t, filepath.Join("/stage", "/keys/kek.tpm"), got.KeyProvider.WrappedKeyPath)
	assert.Equal(t, []string{filepath.Join(wd, "rel/s0"), "/holders/s1"}, got.KeyProvider.Fallbacks[0].ShamirShareFiles)
	assert.Equal(t, []string{"rel/s0", "/holders/s1"}, enc.KeyProvider.Fallbacks[0].ShamirShareFiles, "the live config is not modified")
}
