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
		&models.APIClient{},
		&models.Session{},
		&models.APIToken{},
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

func TestAuthEncryption_ClientSecret(t *testing.T) {
	authEnc, _, cleanup := setupAuthEncryptionTest(t)
	defer cleanup()

	tests := []struct {
		name         string
		clientSecret string
	}{
		{
			name:         "simple client secret",
			clientSecret: "simple-client-secret-123",
		},
		{
			name:         "complex client secret",
			clientSecret: "complex-client-secret-with-special-chars!@#$%^&*()_+-={}[]|\\:;\"'<>?,./",
		},
		{
			name:         "long client secret",
			clientSecret: "very-long-client-secret-" + string(make([]byte, 1000)),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Encrypt client secret
			encryptedData, metadata, err := authEnc.EncryptClientSecret(tt.clientSecret, "test-client")
			require.NoError(t, err)
			assert.NotEmpty(t, encryptedData)

			// When encryption is disabled, metadata will be nil
			if authEnc.service.IsEnabled() {
				assert.NotEmpty(t, metadata)
			}

			// Decrypt client secret
			decryptedSecret, err := authEnc.DecryptClientSecret(encryptedData, metadata, "test-client")
			require.NoError(t, err)
			assert.Equal(t, tt.clientSecret, decryptedSecret)
		})
	}
}

func TestAuthEncryption_APIToken(t *testing.T) {
	authEnc, _, cleanup := setupAuthEncryptionTest(t)
	defer cleanup()

	apiToken := "api-token-xyz789uvw012"

	// Encrypt API token
	encryptedData, metadata, err := authEnc.EncryptAPIToken(apiToken, uint(1))
	require.NoError(t, err)
	assert.NotEmpty(t, encryptedData)

	// When encryption is disabled, metadata will be nil
	if authEnc.service.IsEnabled() {
		assert.NotEmpty(t, metadata)
	}

	// Decrypt API token
	decryptedToken, err := authEnc.DecryptAPIToken(encryptedData, metadata, uint(1))
	require.NoError(t, err)
	assert.Equal(t, apiToken, decryptedToken)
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
	err = db.AutoMigrate(&models.APIClient{})
	require.NoError(t, err)

	// Create encryption config with encryption disabled
	cfg := &config.EncryptionConfig{
		Enabled: false,
	}

	// Create auth encryption service
	authEnc := NewAuthEncryption(cfg, tempDir, db)
	err = authEnc.Initialize("test-passphrase-for-unit-tests")
	require.NoError(t, err)

	clientSecret := "plaintext-client-secret"

	// Encrypt client secret (should return plaintext)
	encryptedData, metadata, err := authEnc.EncryptClientSecret(clientSecret, "test-client")
	require.NoError(t, err)
	assert.Equal(t, []byte(clientSecret), encryptedData)
	assert.Nil(t, metadata)

	// Decrypt client secret (should return as-is)
	decryptedSecret, err := authEnc.DecryptClientSecret(encryptedData, metadata, "test-client")
	require.NoError(t, err)
	assert.Equal(t, clientSecret, decryptedSecret)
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
		&models.APIClient{}, &models.Session{}, &models.APIToken{}, &models.PasswordReset{},
		&models.MFASecret{}, &models.DynamicSecretConfig{}, &models.DynamicSecretLease{},
		&models.NotificationChannel{}, // #2433: now swept by SweepAllTables too
		&models.SystemMetadata{},      // DEK-rotation redo marker
	))

	const passphrase = "test-passphrase-for-key-rotation"
	cfg := &config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}
	authEnc := NewAuthEncryption(cfg, dir, db)
	require.NoError(t, authEnc.Initialize(passphrase))

	// Constructed directly (not via a Store*/Retrieve* convenience wrapper —
	// #1641 deleted those; nothing else ever called them) to still exercise
	// sweepAPIClients re-encrypting a legacy-shaped encrypted_client_secret row
	// during rotation, the scenario those columns are kept for.
	clientSecret := "secret-for-rotation"
	encryptedSecret, metadata, err := authEnc.EncryptClientSecret(clientSecret, "test-client-rotation")
	require.NoError(t, err)
	client := &models.APIClient{
		Name:                  "Test Client",
		ClientID:              "test-client-rotation",
		Scopes:                "read",
		IsActive:              true,
		CreatedAt:             time.Now(),
		EncryptedClientSecret: encryptedSecret,
		ClientSecretMetadata:  models.JSON(metadata),
	}
	require.NoError(t, db.Create(client).Error)

	retrieveSecret := func() string {
		var stored models.APIClient
		require.NoError(t, db.Where("client_id = ?", "test-client-rotation").First(&stored).Error)
		plain, err := authEnc.DecryptClientSecret(stored.EncryptedClientSecret, []byte(stored.ClientSecretMetadata), stored.ClientID)
		require.NoError(t, err)
		return plain
	}
	assert.Equal(t, clientSecret, retrieveSecret())

	keyVersionBefore := authEnc.service.GetKeyVersion()

	require.NoError(t, authEnc.RotateAuthEncryption(passphrase))

	// A real rotation must produce a NEW key version, not silently keep the old one.
	assert.NotEqual(t, keyVersionBefore, authEnc.service.GetKeyVersion(), "RotateAuthEncryption must generate new key material, not just re-encrypt under the same key")

	// The secret, re-encrypted under the new DEK by the sweep, must still decrypt correctly.
	assert.Equal(t, clientSecret, retrieveSecret())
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

// Benchmark tests
func BenchmarkAuthEncryption_EncryptClientSecret(b *testing.B) {
	authEnc, _, cleanup := setupAuthEncryptionTest(&testing.T{})
	defer cleanup()

	clientSecret := "benchmark-client-secret-123456789"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, err := authEnc.EncryptClientSecret(clientSecret, "test-client")
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuthEncryption_DecryptClientSecret(b *testing.B) {
	authEnc, _, cleanup := setupAuthEncryptionTest(&testing.T{})
	defer cleanup()

	clientSecret := "benchmark-client-secret-123456789"
	encryptedData, metadata, err := authEnc.EncryptClientSecret(clientSecret, "test-client")
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := authEnc.DecryptClientSecret(encryptedData, metadata, "test-client")
		if err != nil {
			b.Fatal(err)
		}
	}
}
