package admin

// `admin backup` on a key directory from before a KEK change (#4992,
// REVIEW-5040-DEEP-1 F1): the DEK guard (#4104) passes, because rotate-kek and
// migrate-provider keep the DEK, but the archive would pair the old key files
// with a kek.epoch naming the new KEK; it restores, and the restored server is
// refused at start. The backup must be refused before the archive exists.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

// setKEKEpochRow records epoch as the source database's KEK epoch.
func setKEKEpochRow(t *testing.T, dbPath, epoch string) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	defer func() {
		if s, err := db.DB(); err == nil {
			_ = s.Close()
		}
	}()
	require.NoError(t, db.Where("key = ?", encryption.KEKEpochMetadataKey).Delete(&models.SystemMetadata{}).Error)
	require.NoError(t, db.Create(&models.SystemMetadata{Key: encryption.KEKEpochMetadataKey, Value: epoch}).Error)
}

// sourceKEKEpoch is the KEK epoch of the source's key directory (the cwd).
func sourceKEKEpoch(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	require.NoError(t, err)
	svc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, wd)
	require.NoError(t, svc.Initialize("test-passphrase-1234"))
	defer svc.Shutdown()
	e, err := svc.KEKEpoch()
	require.NoError(t, err)
	return e
}

func TestBackup_RefusesStaleKEKKeyDir(t *testing.T) {
	resetBackupRestoreFlags(t) // cobra flag values (--config) persist into later tests otherwise
	dbPath := filepath.Join(filepath.Dir(sqliteBackupSource(t)), "secrets.db")
	setKEKEpochRow(t, dbPath, "kep-rotated-elsewhere")
	before := map[string][]byte{}
	for _, name := range []string{"dek.key", "kek.salt"} {
		b, err := os.ReadFile(name)
		require.NoError(t, err)
		before[name] = b
	}

	outDir := t.TempDir()
	code, stderr := runBackupCommand(t, filepath.Join(outDir, "backup.tar.gz"))
	require.NotZero(t, code, "a backup with a key directory from before a KEK change must fail (#4992); stderr:\n%s", stderr)
	require.Contains(t, stderr, encryption.ErrKEKEpochMismatch.Error())
	require.Contains(t, stderr, "no archive was written")
	require.Contains(t, stderr, "copy the current key files")
	entries, err := os.ReadDir(outDir)
	require.NoError(t, err)
	require.Empty(t, entries, "a refused backup must leave nothing in the output directory")
	for name, want := range before {
		got, err := os.ReadFile(name)
		require.NoError(t, err)
		require.Equal(t, want, got, "a refused backup must not change %s", name)
	}
}

// The guard does not refuse the current key set: the epoch is this key
// directory's KEK.
func TestBackup_AcceptsCurrentKEKKeyDir(t *testing.T) {
	resetBackupRestoreFlags(t) // cobra flag values (--config) persist into later tests otherwise
	dbPath := filepath.Join(filepath.Dir(sqliteBackupSource(t)), "secrets.db")
	setKEKEpochRow(t, dbPath, sourceKEKEpoch(t))
	archive := filepath.Join(t.TempDir(), "backup.tar.gz")
	code, stderr := runBackupCommand(t, archive)
	require.Zero(t, code, "backup on the current key set; stderr:\n%s", stderr)
	_, err := os.Stat(archive)
	require.NoError(t, err)
}
