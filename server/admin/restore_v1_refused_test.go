// restore_v1_refused_test.go: a signed v2 archive relabelled format_version 1 must not skip the manifest
// signature (KFZ-2026-186). The attacker below uses only the legitimate v2 archive bytes: it loads the rows
// into a fresh SQLite file, edits one row and repackages that file with the archive's own key files as a v1
// archive. Does NOT verify: a PostgreSQL target (v1 refuses one anyway), or a login with the tampered row.
package admin

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/backupfmt"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// relabelledV1Fixture backs up a real install with one user, forges the v1 relabel of that archive with the
// user renamed, and returns the forged archive and a restore target config.
func relabelledV1Fixture(t *testing.T) (forged string, dstDB string) {
	t.Helper()
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	const pass = "test-passphrase-1234"
	t.Setenv("KEYORIX_MASTER_PASSWORD", pass)

	srcDir := t.TempDir()
	chdirTest(t, srcDir)
	encCfg := &config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}
	require.NoError(t, encryption.NewService(encCfg, srcDir).Initialize(pass))
	configPathFlag = writeBackupRestoreTestConfig(t, srcDir, filepath.Join(srcDir, "secrets.db"))
	srcCfg, err := loadConfig()
	require.NoError(t, err)
	st, err := storage.NewStorageFactory().CreateStorage(srcCfg)
	require.NoError(t, err)
	_, err = st.CreateUser(context.Background(), &models.User{Username: "alice", UsernameFolded: "alice",
		Email: "alice@example.com", EmailFolded: "alice@example.com", PasswordHash: "operator-hash"})
	require.NoError(t, err)
	signedArchive := filepath.Join(t.TempDir(), "signed-v2.tar.gz")
	backupOutput = signedArchive
	require.NoError(t, runAdminBackup(nil, nil))

	forged = forgeV1FromSignedV2(t, signedArchive)

	dstDir := t.TempDir()
	chdirTest(t, dstDir)
	dstDB = filepath.Join(dstDir, "secrets.db")
	configPathFlag = writeBackupRestoreTestConfig(t, dstDir, dstDB)
	restoreInput, restoreOverwriteExisting, restoreMaxEntryBytes, restoreMaxTotalBytes = forged, false, 0, 0
	return forged, dstDB
}

// TestAdminRestore_RelabelledV1Archive_IsRefused is red before the fix: the relabelled archive
// restored, "verify-audit" said VALID, and the edited row was installed.
func TestAdminRestore_RelabelledV1Archive_IsRefused(t *testing.T) {
	_, dstDB := relabelledV1Fixture(t)
	out, err := captureStdout(t, func() error { return runAdminRestore(nil, nil) })
	require.Error(t, err, "a v1 archive must be refused\n%s", out)
	require.Contains(t, err.Error(), "retired v1 format")
	require.Contains(t, err.Error(), "no manifest signature")
	_, statErr := os.Stat(dstDB)
	require.True(t, os.IsNotExist(statErr), "nothing may be written to the restore target: the tampered row must not be installed")
}

// forgeV1FromSignedV2 is the attacker: no passphrase, no Service.
func forgeV1FromSignedV2(t *testing.T, signedArchive string) string {
	t.Helper()
	stage := t.TempDir()
	f, err := os.Open(signedArchive) // #nosec G304 -- test fixture
	require.NoError(t, err)
	manifest, err := backupfmt.ExtractArchive(f, stage, 0, 0)
	_ = f.Close()
	require.NoError(t, err)

	atkDir := t.TempDir()
	atkDB := filepath.Join(atkDir, "forged.db")
	atkCfgPath := filepath.Join(atkDir, "atk.yaml")
	require.NoError(t, os.WriteFile(atkCfgPath, fmt.Appendf(nil,
		"storage:\n  type: local\n  database:\n    path: %s\n  encryption:\n    enabled: false\n", atkDB), 0600))
	atkCfg, err := config.Load(atkCfgPath)
	require.NoError(t, err)
	_, err = storage.NewStorageFactory().CreateStorage(atkCfg) // migrate an empty file
	require.NoError(t, err)
	db, err := storage.OpenGormDB(atkCfg)
	require.NoError(t, err)
	require.NoError(t, backupfmt.LoadArchive(db, manifest, stage))
	res := db.Exec("UPDATE users SET username='mallory', username_folded='mallory', password_hash='attacker-hash' WHERE username='alice'")
	require.NoError(t, res.Error)
	require.EqualValues(t, 1, res.RowsAffected)
	require.NoError(t, db.Exec("PRAGMA wal_checkpoint(TRUNCATE)").Error)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())
	dbBytes, err := os.ReadFile(atkDB) // #nosec G304 -- test fixture
	require.NoError(t, err)

	sum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	v1 := v1TestManifest{FormatVersion: retiredFormatVersion, CreatedAt: time.Now().UTC(), Backend: "sqlite",
		DBFile: v1TestFileEntry{OriginalPath: "secrets.db", TarName: "db.sqlite", Mode: 0600, SHA256: sum(dbBytes), Size: int64(len(dbBytes))}}
	var keyBlobs [][]byte
	for i, kf := range manifest.KeyFiles {
		b, rerr := os.ReadFile(filepath.Join(stage, kf.TarName)) // #nosec G304 -- test fixture
		require.NoError(t, rerr)
		keyBlobs = append(keyBlobs, b) // the legitimate wrapped key files, unchanged
		v1.KeyFiles = append(v1.KeyFiles, v1TestFileEntry{OriginalPath: kf.OriginalPath,
			TarName: fmt.Sprintf("keyfiles/%d", i), Mode: 0600, SHA256: sum(b), Size: int64(len(b))})
	}
	out := filepath.Join(t.TempDir(), "relabelled-v1.tar.gz")
	writeV1TestArchive(t, out, v1, dbBytes, keyBlobs)
	return out
}

// v1TestManifest and v1TestFileEntry reproduce the retired v1 MANIFEST.json shape, only so the attacker in
// forgeV1FromSignedV2 can build the archive the removed v1 reader used to accept.
type v1TestManifest struct {
	FormatVersion int               `json:"format_version"`
	CreatedAt     time.Time         `json:"created_at"`
	Backend       string            `json:"backend"`
	DBFile        v1TestFileEntry   `json:"db_file"`
	KeyFiles      []v1TestFileEntry `json:"key_files"`
}

type v1TestFileEntry struct {
	OriginalPath string `json:"original_path"`
	TarName      string `json:"tar_name"`
	Mode         uint32 `json:"mode"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
}

func writeV1TestArchive(t *testing.T, path string, m v1TestManifest, dbBytes []byte, keyBlobs [][]byte) {
	t.Helper()
	f, err := os.Create(path) // #nosec G304 -- test-controlled path under t.TempDir()
	require.NoError(t, err)
	defer f.Close() //nolint:errcheck
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	put := func(name string, data []byte) {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Typeflag: tar.TypeReg, Size: int64(len(data))}))
		_, werr := tw.Write(data)
		require.NoError(t, werr)
	}
	mj, err := json.Marshal(m)
	require.NoError(t, err)
	put("MANIFEST.json", mj)
	put("db.sqlite", dbBytes)
	for i, b := range keyBlobs {
		put(fmt.Sprintf("keyfiles/%d", i), b)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
}
