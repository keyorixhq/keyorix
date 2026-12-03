package encryptionops

// kek_epoch_test.go: rotate-kek and migrate-provider move the database's KEK
// epoch (kek_epoch.go, #4992), and a key change from a host whose key files are
// not the database's current set is refused before it writes anything.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func kekEpochDB(t *testing.T, cfg *config.Config) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(cfg.Storage.Database.Path), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if s, err := db.DB(); err == nil {
			_ = s.Close()
		}
	})
	return db
}

func kekEpochValue(t *testing.T, db *gorm.DB, key string) (string, bool) {
	t.Helper()
	var rows []models.SystemMetadata
	if err := db.Where("key = ?", key).Limit(1).Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		return "", false
	}
	return rows[0].Value, true
}

func kekEpochOf(t *testing.T, enc *config.EncryptionConfig, passphrase string) string {
	t.Helper()
	baseDir, _ := os.Getwd()
	svc := encryption.NewService(enc, baseDir)
	if err := svc.Initialize(passphrase); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer svc.Shutdown()
	e, err := svc.KEKEpoch()
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestRotateKEK_MovesKEKEpoch(t *testing.T) {
	chdirTemp(t)
	cfg, _, _ := kekFixture(t)
	certifiedInstall(t, cfg, false)
	db := kekEpochDB(t, cfg)
	if _, found := kekEpochValue(t, db, encryption.KEKEpochMetadataKey); found {
		t.Fatal("fixture: a KEK epoch before any server start")
	}

	setNewPassphraseEnv(t, testNewPassphrase)
	if out, err := captureOutput(t, func() error {
		return RotateKEKWithConfig(cfg, true, zeroPassSrc(), zeroPassSrc())
	}); err != nil {
		t.Fatalf("RotateKEKWithConfig: %v\n%s", err, out)
	}
	want := kekEpochOf(t, &cfg.Storage.Encryption, testNewPassphrase)
	if v, _ := kekEpochValue(t, db, encryption.KEKEpochMetadataKey); v != want {
		t.Fatalf("KEK epoch after rotate-kek = %q, want the new KEK's %q", v, want)
	}
	if _, found := kekEpochValue(t, db, "kek.epoch.next"); found {
		t.Fatal("rotate-kek left kek.epoch.next behind")
	}
}

// rotate-kek on a host whose key files are not the database's current set
// (the database moved to another KEK) is refused before any key file changes.
func TestRotateKEK_RefusedFromHostWithStaleKEK(t *testing.T) {
	chdirTemp(t)
	cfg, _, _ := kekFixture(t)
	certifiedInstall(t, cfg, false)
	db := kekEpochDB(t, cfg)
	if err := db.Create(&models.SystemMetadata{Key: encryption.KEKEpochMetadataKey, Value: "kep-rotated-elsewhere"}).Error; err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(cfg.Storage.Encryption.DEKPath)
	if err != nil {
		t.Fatal(err)
	}

	setNewPassphraseEnv(t, testNewPassphrase)
	_, err = captureOutput(t, func() error {
		return RotateKEKWithConfig(cfg, true, zeroPassSrc(), zeroPassSrc())
	})
	if !errors.Is(err, encryption.ErrKEKEpochMismatch) {
		t.Fatalf("rotate-kek from a stale host: %v, want ErrKEKEpochMismatch", err)
	}
	after, err := os.ReadFile(cfg.Storage.Encryption.DEKPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("a refused rotate-kek rewrote dek.key")
	}
	if _, found := kekEpochValue(t, db, "kek.epoch.next"); found {
		t.Fatal("a refused rotate-kek recorded kek.epoch.next")
	}
}

func TestMigrateProvider_MovesKEKEpoch(t *testing.T) {
	chdirTemp(t)
	cfg, _ := migrateFixture(t)
	certifiedInstall(t, cfg, false)
	db := kekEpochDB(t, cfg)
	old := kekEpochOf(t, &cfg.Storage.Encryption, testBaselinePassphrase)

	keyFile := filepath.Join(t.TempDir(), "raw.key")
	raw := make([]byte, crypto.KEKSize)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(raw)), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := MigrateOpts{ToType: "file", ToFilePath: keyFile}
	if out, err := captureOutput(t, func() error {
		return MigrateProviderWithConfig(cfg, opts, true, zeroPassSrc(), zeroPassSrc())
	}); err != nil {
		t.Fatalf("MigrateProviderWithConfig: %v\n%s", err, out)
	}
	tgt, err := TargetEncryptionConfig(&cfg.Storage.Encryption, opts)
	if err != nil {
		t.Fatal(err)
	}
	pass, err := TargetPassphrase(tgt.KeyProvider.Type, zeroPassSrc())
	if err != nil {
		t.Fatal(err)
	}
	want := kekEpochOf(t, &tgt, pass)
	if want == old {
		t.Fatalf("fixture: the target provider's KEK epoch equals the old one (%q)", old)
	}
	if v, _ := kekEpochValue(t, db, encryption.KEKEpochMetadataKey); v != want {
		t.Fatalf("KEK epoch after migrate-provider = %q, want the target KEK's %q", v, want)
	}
}
