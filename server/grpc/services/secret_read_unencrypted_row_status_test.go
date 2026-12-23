package services

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// TestSecretRead_UnencryptedRowMapsLikeMalformedMetadata proves that the refusal of
// an unencrypted version row on an encryption-enabled install gets the same client
// status as the existing malformed-metadata refusal: the gRPC code, and the HTTP
// branches (storage-unavailable, read refusal, permission refusal), which all
// classify by these sentinels and core.ClassifySecretReadRefusal. Both errors come
// from a real core read, not from literals.
func TestSecretRead_UnencryptedRowMapsLikeMalformedMetadata(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "k.db")), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.Project{}, &models.Environment{}, &models.SecretNode{}, &models.SecretVersion{}, &models.SecretAccessSchedule{}, &models.AuditEvent{}, &models.SecretAccessLog{}))
	require.NoError(t, db.Create(&models.Project{ID: 1, Name: "p"}).Error)
	require.NoError(t, db.Create(&models.Environment{ID: 1, ProjectID: 1, Name: "e"}).Error)
	enc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, t.TempDir())
	require.NoError(t, enc.Initialize("test-passphrase"))
	newCore := func() *core.KeyorixCore {
		c := core.NewKeyorixCore(store.NewLocalStorage(db))
		c.SetSecretValueEncryptor(enc)
		return c
	}

	s, err := newCore().CreateSecret(ctx, &core.CreateSecretRequest{
		Name: "s", Value: []byte("encrypted-value"), ProjectID: 1, EnvironmentID: 1, Type: "password", CreatedBy: "unit-test",
	})
	require.NoError(t, err)
	readWithMeta := func(meta string) error {
		t.Helper()
		require.NoError(t, db.Exec("UPDATE secret_versions SET encrypted_value = ?, encryption_metadata = ? WHERE secret_node_id = ?",
			[]byte("synthetic-stored-bytes"), meta, s.ID).Error)
		_, rerr := newCore().GetSecretValue(ctx, s.ID)
		require.Error(t, rerr)
		return rerr
	}
	unencrypted := readWithMeta("{}")
	require.Contains(t, unencrypted.Error(), "is not encrypted; encryption is enabled")
	malformed := readWithMeta("{not json")
	require.Contains(t, malformed.Error(), "malformed encryption metadata")

	for name, e := range map[string]error{"unencrypted": unencrypted, "malformed": malformed} {
		_, refusal := core.ClassifySecretReadRefusal(e)
		require.False(t, refusal, "%s: not a read refusal", name)
		require.False(t, errors.Is(e, core.ErrStorageReadUnavailable), "%s: not storage-unavailable", name)
		require.False(t, errors.Is(e, core.ErrPermissionDenied), "%s: not a permission refusal", name)
	}
	gotUnencrypted := status.Convert(mapSecretReadError(ctx, unencrypted))
	gotMalformed := status.Convert(mapSecretReadError(ctx, malformed))
	require.Equal(t, codes.Internal, gotMalformed.Code())
	require.Equal(t, gotMalformed.Code(), gotUnencrypted.Code())
	require.Equal(t, gotMalformed.Message(), gotUnencrypted.Message(), "the client text does not tell the two apart")
	require.NotContains(t, gotUnencrypted.Message(), "synthetic-stored-bytes")
}
