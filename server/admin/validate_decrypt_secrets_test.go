// validate_decrypt_secrets_test.go -- DB-INTEGRITY-1 item 3: `admin validate
// --decrypt-secrets` decrypts every stored secret version with the current key
// and names the failing ids, never a value, and writes nothing.
//
// The flag is set by name through cobra, so at main (no such flag) the tests
// fail on "unknown flag" rather than on a compile error.
//
// Not t.Parallel(): package convention (chdirTest, configPathFlag, os.Stdout).
package admin

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const (
	decryptPassphrase = "decrypt-secrets-pass-1234"
	decryptOKLine     = "Stored secret versions decrypt with the current key: OK"
	decryptFailedLine = "Stored secret versions decrypt with the current key: FAILED"
)

type decryptWorld struct {
	dbPath   string
	db       *gorm.DB
	versions []uint
	values   []string
}

// newDecryptWorld is a migrated, encryption-enabled SQLite database holding
// three secret versions encrypted the way the core write path does (AAD bound
// to secret, project and version).
func newDecryptWorld(t *testing.T) *decryptWorld {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", decryptPassphrase)
	dir := t.TempDir()
	chdirTest(t, dir)
	encCfg := &config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}
	svc := encryption.NewService(encCfg, dir)
	require.NoError(t, svc.Initialize(decryptPassphrase))
	t.Cleanup(svc.Shutdown)

	w := &decryptWorld{dbPath: filepath.Join(dir, "secrets.db")}
	orig := configPathFlag
	t.Cleanup(func() { configPathFlag = orig })
	configPathFlag = writeBackupRestoreTestConfig(t, dir, w.dbPath)
	cfg, err := loadConfig()
	require.NoError(t, err)
	_, err = createStorageClosedAtCleanup(t, cfg) // creates and migrates the database
	require.NoError(t, err)

	w.db, err = storage.OpenGormDB(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { closeGormDB(w.db) })
	node := &models.SecretNode{ProjectID: 1, Name: "db-password", IsSecret: true}
	require.NoError(t, w.db.Create(node).Error)
	for v := 1; v <= 3; v++ {
		value := "PLAINTEXT-VALUE-" + string(rune('A'+v))
		enc, meta, err := svc.EncryptSecretWithAAD([]byte(value), encryption.SecretAAD(node.ID, node.ProjectID, v))
		require.NoError(t, err)
		row := &models.SecretVersion{SecretNodeID: node.ID, VersionNumber: v, EncryptedValue: enc, EncryptionMetadata: models.JSON(meta)}
		require.NoError(t, w.db.Create(row).Error)
		w.versions = append(w.versions, row.ID)
		w.values = append(w.values, value)
	}
	return w
}

func setDecryptSecretsFlag(t *testing.T) {
	t.Helper()
	require.NoError(t, validateCmd.Flags().Set("decrypt-secrets", "true"))
	t.Cleanup(func() { _ = validateCmd.Flags().Set("decrypt-secrets", "false") })
}

func fileSum(t *testing.T, path string) [32]byte {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return sha256.Sum256(b)
}

func TestValidateDecryptSecrets_HealthyDatabasePasses(t *testing.T) {
	newDecryptWorld(t)
	setDecryptSecretsFlag(t)
	out, err := runValidateForTest(t)
	require.NoError(t, err, "output:\n%s", out)
	require.Contains(t, out, decryptOKLine+" (3 of 3 decrypted")
}

// Each damaged version is named by id with its reason; no value, plaintext or
// ciphertext, reaches the output; and the database file is byte-identical
// afterwards.
func TestValidateDecryptSecrets_NamesFailingIDsOnlyAndWritesNothing(t *testing.T) {
	w := newDecryptWorld(t)
	var v1 models.SecretVersion
	require.NoError(t, w.db.First(&v1, w.versions[0]).Error)
	ed, err := encryption.DeserializeEncryptedData(v1.EncryptedValue)
	require.NoError(t, err)
	ed.Data[0] ^= 0x01
	flipped, err := encryption.SerializeEncryptedData(ed)
	require.NoError(t, err)
	require.NoError(t, w.db.Model(&models.SecretVersion{}).Where("id = ?", w.versions[0]).Update("encrypted_value", flipped).Error)
	require.NoError(t, w.db.Model(&models.SecretVersion{}).Where("id = ?", w.versions[2]).Update("encryption_metadata", models.JSON(`{}`)).Error)
	closeGormDB(w.db)
	before := fileSum(t, w.dbPath)

	setDecryptSecretsFlag(t)
	out, err := runValidateForTest(t)
	require.Error(t, err, "output:\n%s", out)
	require.Contains(t, err.Error(), "2 secret version(s) do not decrypt")
	require.Contains(t, out, decryptFailedLine+", 2 of 3 do not open")
	require.Contains(t, out, "id=1 secret=1 version=1: it does not decrypt with the current key")
	require.Contains(t, out, "id=3 secret=1 version=3: it is not encrypted, but encryption is enabled")
	require.NotContains(t, out, "id=2 ")
	for _, v := range w.values {
		require.NotContains(t, out, v)
	}
	require.False(t, bytes.Contains([]byte(out), v1.EncryptedValue[:20]), "ciphertext in the output")
	require.Equal(t, before, fileSum(t, w.dbPath), "validate --decrypt-secrets changed the database file")
}

// A key that is not the database's fails every version instead of passing.
func TestValidateDecryptSecrets_WrongKeyFailsEveryVersion(t *testing.T) {
	w := newDecryptWorld(t)
	closeGormDB(w.db)
	otherDir := t.TempDir()
	other := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, otherDir)
	require.NoError(t, other.Initialize(decryptPassphrase))
	other.Shutdown()
	for _, f := range []string{"dek.key", "kek.salt"} {
		b, err := os.ReadFile(filepath.Join(otherDir, f))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(f, b, 0o600))
	}

	setDecryptSecretsFlag(t)
	out, err := runValidateForTest(t)
	require.Error(t, err, "output:\n%s", out)
	require.Contains(t, out, decryptFailedLine+", 3 of 3 do not open")
}

// Without the flag validate does not decrypt anything and says nothing about it.
func TestValidateDecryptSecrets_OffByDefault(t *testing.T) {
	w := newDecryptWorld(t)
	require.NoError(t, w.db.Model(&models.SecretVersion{}).Where("id = ?", w.versions[0]).Update("encryption_metadata", models.JSON(`{}`)).Error)
	out, err := runValidateForTest(t)
	require.NoError(t, err, "output:\n%s", out)
	require.NotContains(t, out, "Stored secret versions decrypt")
}

// A passphrase flag without --decrypt-secrets would be read by nothing: it is
// refused instead of silently ignored.
func TestValidateDecryptSecrets_PassphraseFlagNeedsTheFlag(t *testing.T) {
	newDecryptWorld(t)
	setPassphraseSource(t, &validatePassphraseSource, crypto.PassphraseSource{Stdin: true})
	out, err := runValidateForTest(t)
	require.Error(t, err, "output:\n%s", out)
	require.Contains(t, err.Error(), "only used with --decrypt-secrets")
}

// When the schema check fails the decrypt pass does not run, and says so
// instead of leaving no line at all.
func TestValidateDecryptSecrets_SchemaRefusalPrintsNotChecked(t *testing.T) {
	w := newDecryptWorld(t)
	require.NoError(t, w.db.Where("1 = 1").Delete(&models.SystemMetadata{}).Error)
	above := strconv.Itoa(storage.CurrentSchemaEpoch() + 5)
	require.NoError(t, w.db.Create(&models.SystemMetadata{Key: "schema_epoch", Value: above, UpdatedAt: time.Now()}).Error)
	closeGormDB(w.db)

	setDecryptSecretsFlag(t)
	out, err := runValidateForTest(t)
	require.Error(t, err, "output:\n%s", out)
	require.Contains(t, out, validateFailedLine)
	require.Contains(t, out, "Stored secret versions decrypt with the current key: NOT CHECKED (the schema check above failed)")
}
