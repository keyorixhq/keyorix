package core

// With a secret-value encryptor wired, every version row the core writes carries an
// encryption envelope. A stored row whose encryption_metadata is the plaintext
// marker (NULL, "", "{}" or JSON null) is therefore not a row this install wrote,
// and its bytes must not be returned as the secret's value. With encryption
// disabled the marker is the normal row shape and keeps reading.

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// unencryptedRowDB is a file-backed SQLite DB (so a fresh core sees the same rows;
// a :memory: DB is per connection) with one project and environment.
func unencryptedRowDB(t *testing.T) *gorm.DB {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "k.db")), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.Project{}, &models.Environment{}, &models.SecretNode{}, &models.SecretVersion{}, &models.SecretAccessSchedule{}, &models.AuditEvent{}, &models.SecretAccessLog{}))
	require.NoError(t, db.Create(&models.Project{ID: 1, Name: "p"}).Error)
	require.NoError(t, db.Create(&models.Environment{ID: 1, ProjectID: 1, Name: "e"}).Error)
	return db
}

func unencryptedRowEncryptor(t *testing.T) *encryption.Service {
	t.Helper()
	enc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, t.TempDir())
	require.NoError(t, enc.Initialize("test-passphrase"))
	return enc
}

// unencryptedRowCore builds a fresh core (empty latest-version cache) over db; enc
// may be nil for an encryption-disabled core.
func unencryptedRowCore(t *testing.T, db *gorm.DB, enc *encryption.Service) *KeyorixCore {
	t.Helper()
	c := NewKeyorixCore(store.NewLocalStorage(db))
	if enc != nil {
		c.SetSecretValueEncryptor(enc)
		require.True(t, c.SecretValueEncryptionActive())
	}
	return c
}

// rewriteVersionRow rewrites one stored version row in place at the storage layer.
func rewriteVersionRow(t *testing.T, db *gorm.DB, secretID uint, versionNumber int, value []byte, meta any) {
	t.Helper()
	res := db.Exec("UPDATE secret_versions SET encrypted_value = ?, encryption_metadata = ? WHERE secret_node_id = ? AND version_number = ?", value, meta, secretID, versionNumber)
	require.NoError(t, res.Error)
	require.EqualValues(t, 1, res.RowsAffected)
}

// plaintextMarkerShapes is every spelling versionMetadataStatus classifies as
// metadataPlaintext.
var plaintextMarkerShapes = []struct {
	name string
	meta any
}{
	{"sql-null", nil},
	{"empty", ""},
	{"empty-object", "{}"},
	{"json-null", "null"},
}

func TestSecretValue_UnencryptedRowRefusedWhenEncryptionEnabled(t *testing.T) {
	stored := []byte("synthetic-unencrypted-value")
	for _, m := range plaintextMarkerShapes {
		t.Run(m.name, func(t *testing.T) {
			ctx := context.Background()
			db := unencryptedRowDB(t)
			enc := unencryptedRowEncryptor(t)

			s, err := unencryptedRowCore(t, db, enc).CreateSecret(ctx, mkCreateReq(1, 1, "encrypted-value"))
			require.NoError(t, err)
			got, err := unencryptedRowCore(t, db, enc).GetSecretValue(ctx, s.ID)
			require.NoError(t, err, "control: the encrypted row reads")
			require.Equal(t, "encrypted-value", string(got))

			rewriteVersionRow(t, db, s.ID, 1, stored, m.meta)
			got, err = unencryptedRowCore(t, db, enc).GetSecretValue(ctx, s.ID)
			require.Error(t, err, "a row without an envelope must not be served while encryption is enabled; served %d bytes", len(got))
			require.Nil(t, got)
			require.Contains(t, err.Error(), "is not encrypted; encryption is enabled")
			require.NotContains(t, err.Error(), string(stored), "the error must not repeat the stored bytes")
		})
	}
}

// Rollback decrypts the target version and stores it again as a new, encrypted
// version, so it must refuse an unencrypted target rather than re-encrypt it.
func TestSecretValue_RollbackToUnencryptedRowRefusedWhenEncryptionEnabled(t *testing.T) {
	ctx := context.Background()
	db := unencryptedRowDB(t)
	enc := unencryptedRowEncryptor(t)

	c := unencryptedRowCore(t, db, enc)
	grantGateHolder(t, db, 1, Scope{}, permSecretsWrite) // RollbackSecret decides the route gate in core; migrates users
	ensureActiveActor(t, c.storage, 1)
	s, err := c.CreateSecret(ctx, mkCreateReq(1, 1, "v1"))
	require.NoError(t, err)
	_, err = c.RotateSecret(ctx, s.ID, []byte("v2"), 0, "actor")
	require.NoError(t, err)

	rewriteVersionRow(t, db, s.ID, 1, []byte("synthetic-unencrypted-value"), "{}")
	c = unencryptedRowCore(t, db, enc)
	_, err = c.RollbackSecret(ctx, s.ID, 1, 1, "actor")
	require.Error(t, err)
	require.Contains(t, err.Error(), "is not encrypted; encryption is enabled")

	got, err := unencryptedRowCore(t, db, enc).GetSecretValue(ctx, s.ID)
	require.NoError(t, err)
	require.Equal(t, "v2", string(got), "a refused rollback leaves the current version in place")
}

// Control, green before and after: with encryption disabled, "{}" is the normal
// row shape and must keep reading.
func TestSecretValue_UnencryptedRowReadableWhenEncryptionDisabled(t *testing.T) {
	ctx := context.Background()
	db := unencryptedRowDB(t)
	s, err := unencryptedRowCore(t, db, nil).CreateSecret(ctx, mkCreateReq(1, 1, "dev-value"))
	require.NoError(t, err)
	var meta string
	require.NoError(t, db.Raw("SELECT encryption_metadata FROM secret_versions WHERE secret_node_id = ?", s.ID).Scan(&meta).Error)
	require.Equal(t, "{}", meta, "premise: encryption-disabled writes carry the plaintext marker")
	got, err := unencryptedRowCore(t, db, nil).GetSecretValue(ctx, s.ID)
	require.NoError(t, err)
	require.Equal(t, "dev-value", string(got))
}
