package encryption

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func setupAuthEncryptionTest(t *testing.T) (*AuthEncryption, *gorm.DB, func()) {
	// Create temporary directory for test
	tempDir, err := os.MkdirTemp("", "auth_encryption_test")
	require.NoError(t, err)

	// Create test database
	db, err := gorm.Open(sqlite.Open(filepath.Join(tempDir, "test.db")), &gorm.Config{})
	require.NoError(t, err)

	// Auto-migrate tables
	err = db.AutoMigrate(
		&models.Session{},
		&models.PasswordReset{},
	)
	require.NoError(t, err)

	// Create encryption config with encryption disabled for simpler testing
	cfg := &config.EncryptionConfig{
		Enabled: false,
	}

	// Create auth encryption service
	authEnc := NewAuthEncryption(cfg, tempDir, db)
	err = authEnc.Initialize("test-passphrase-for-unit-tests")
	require.NoError(t, err)

	// Cleanup function
	cleanup := func() {
		_ = os.RemoveAll(tempDir)
	}

	return authEnc, db, cleanup
}

func TestAuthEncryption_PasswordResetToken(t *testing.T) {
	authEnc, _, cleanup := setupAuthEncryptionTest(t)
	defer cleanup()

	resetToken := "password-reset-token-mno345pqr678"

	// Encrypt password reset token
	encryptedData, metadata, err := authEnc.EncryptPasswordResetToken(resetToken, uint(1))
	require.NoError(t, err)
	assert.NotEmpty(t, encryptedData)

	// When encryption is disabled, metadata will be nil
	if authEnc.service.IsEnabled() {
		assert.NotEmpty(t, metadata)
	}

	// Decrypt password reset token
	decryptedToken, err := authEnc.DecryptPasswordResetToken(encryptedData, metadata, uint(1))
	require.NoError(t, err)
	assert.Equal(t, resetToken, decryptedToken)
}

func TestAuthEncryption_DisabledEncryption(t *testing.T) {
	// Create temporary directory for test
	tempDir, err := os.MkdirTemp("", "auth_encryption_disabled_test")
	require.NoError(t, err)
	defer func() { _ = os.RemoveAll(tempDir) }()

	// Create test database
	db, err := gorm.Open(sqlite.Open(filepath.Join(tempDir, "test.db")), &gorm.Config{})
	require.NoError(t, err)

	// Auto-migrate tables
	err = db.AutoMigrate(&models.PasswordReset{})
	require.NoError(t, err)

	// Create encryption config with encryption disabled
	cfg := &config.EncryptionConfig{
		Enabled: false,
	}

	// Create auth encryption service
	authEnc := NewAuthEncryption(cfg, tempDir, db)
	err = authEnc.Initialize("test-passphrase-for-unit-tests")
	require.NoError(t, err)

	resetToken := "plaintext-reset-token"

	// Encrypt reset token (should return plaintext)
	encryptedData, metadata, err := authEnc.EncryptPasswordResetToken(resetToken, uint(1))
	require.NoError(t, err)
	assert.Equal(t, []byte(resetToken), encryptedData)
	assert.Nil(t, metadata)

	// Decrypt reset token (should return as-is)
	decryptedToken, err := authEnc.DecryptPasswordResetToken(encryptedData, metadata, uint(1))
	require.NoError(t, err)
	assert.Equal(t, resetToken, decryptedToken)
}

// TestAuthEncryption_KeyRotation exercises the REAL rotation path (#197): unlike the rest of
// this file, encryption must be enabled with real on-disk key material, since a true DEK
// rotation (new key generated, old key wiped) is meaningless against the pass-through
// no-op encryption setupAuthEncryptionTest otherwise uses.
func TestAuthEncryption_KeyRotation(t *testing.T) {
	dir := t.TempDir()
	db, err := gorm.Open(sqlite.Open(filepath.Join(dir, "test.db")), &gorm.Config{})
	require.NoError(t, err)
	// RotateAuthEncryption delegates to RotateDEKWithSweep, which sweeps every
	// DEK-encrypted table (see SweepAllTables), not just the auth-specific ones.
	require.NoError(t, db.AutoMigrate(
		&models.SecretNode{}, &models.SecretVersion{},
		&models.Session{}, &models.PasswordReset{},
		&models.MFASecret{}, &models.DynamicSecretConfig{}, &models.DynamicSecretLease{},
		&models.NotificationChannel{}, // #2433: now swept by SweepAllTables too
		&models.SystemMetadata{},      // DEK-rotation redo marker
	))

	const passphrase = "test-passphrase-for-key-rotation"
	cfg := &config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}
	authEnc := NewAuthEncryption(cfg, dir, db)
	require.NoError(t, authEnc.Initialize(passphrase))

	// A password_resets row stands in for any DEK-encrypted auth row the
	// rotation's sweep must carry over to the new DEK.
	resetToken := "reset-token-for-rotation"
	encryptedToken, metadata, err := authEnc.EncryptPasswordResetToken(resetToken, uint(42))
	require.NoError(t, err)
	reset := &models.PasswordReset{
		UserID:         42,
		Token:          "hash-rotation",
		CreatedAt:      time.Now(),
		EncryptedToken: encryptedToken,
		TokenMetadata:  models.JSON(metadata),
	}
	require.NoError(t, db.Create(reset).Error)

	retrieveToken := func() string {
		var stored models.PasswordReset
		require.NoError(t, db.Where("token = ?", "hash-rotation").First(&stored).Error)
		plain, err := authEnc.DecryptPasswordResetToken(stored.EncryptedToken, []byte(stored.TokenMetadata), stored.UserID)
		require.NoError(t, err)
		return plain
	}
	assert.Equal(t, resetToken, retrieveToken())

	keyVersionBefore := authEnc.service.GetKeyVersion()

	require.NoError(t, authEnc.RotateAuthEncryption(passphrase))

	// A real rotation must produce a NEW key version, not silently keep the old one.
	assert.NotEqual(t, keyVersionBefore, authEnc.service.GetKeyVersion(), "RotateAuthEncryption must generate new key material, not just re-encrypt under the same key")

	// The token, re-encrypted under the new DEK by the sweep, must still decrypt correctly.
	assert.Equal(t, resetToken, retrieveToken())
}

func TestAuthEncryption_GetStatus(t *testing.T) {
	authEnc, _, cleanup := setupAuthEncryptionTest(t)
	defer cleanup()

	status := authEnc.GetAuthEncryptionStatus()

	assert.Contains(t, status, "enabled")
	assert.Contains(t, status, "initialized")

	// When encryption is disabled in config, it should be reflected in status
	assert.False(t, status["enabled"].(bool))
	// When encryption is disabled, initialized should also be false
	assert.False(t, status["initialized"].(bool))

	if keyVersion, ok := status["key_version"]; ok && status["enabled"].(bool) {
		assert.NotEmpty(t, keyVersion)
	}
}
