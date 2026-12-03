package encryptionops

// kek_epoch_writers_test.go: every command that opens the key directory for
// writing (openKeyWriter, openAuthKeyWriter) is refused on a host whose KEK is
// not the database's (#4992, REVIEW-5040-DEEP-1 F1, REVIEW-5040-DEEP-2 N1),
// before it writes a key file or a row. A DEK rotation there used to run and
// leave a database no key set can start on.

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
)

// kekEpochWriters is every openKeyWriter and openAuthKeyWriter command, run
// with the baseline passphrase as the current one.
func kekEpochWriters() map[string]func(t *testing.T, cfg *config.Config) error {
	return map[string]func(t *testing.T, cfg *config.Config) error{
		"rotate": func(_ *testing.T, cfg *config.Config) error {
			return RotateWithConfig(cfg, true, false, zeroPassSrc())
		},
		"upgrade-aad": func(_ *testing.T, cfg *config.Config) error {
			return UpgradeAADWithConfig(cfg, zeroPassSrc())
		},
		"rotate-kek": func(t *testing.T, cfg *config.Config) error {
			setNewPassphraseEnv(t, testNewPassphrase)
			return RotateKEKWithConfig(cfg, true, zeroPassSrc(), zeroPassSrc())
		},
		"migrate-provider": func(t *testing.T, cfg *config.Config) error {
			keyFile := filepath.Join(t.TempDir(), "raw.key")
			raw := make([]byte, crypto.KEKSize)
			if _, err := rand.Read(raw); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(raw)), 0o600); err != nil {
				t.Fatal(err)
			}
			return MigrateProviderWithConfig(cfg, MigrateOpts{ToType: "file", ToFilePath: keyFile}, true, zeroPassSrc(), zeroPassSrc())
		},
		"auth-rotate": func(_ *testing.T, cfg *config.Config) error {
			return RotateAuthEncryptionWithConfig(cfg, true, zeroPassSrc())
		},
		"auth-migrate": func(_ *testing.T, cfg *config.Config) error {
			return MigrateAuthDataWithConfig(cfg, false, zeroPassSrc())
		},
	}
}

// metadataSnapshot is every system_metadata row (dek.epoch, kek.epoch, the
// rotation markers, the audit verification state).
func metadataSnapshot(t *testing.T, cfg *config.Config) map[string]string {
	t.Helper()
	var rows []models.SystemMetadata
	if err := kekEpochDB(t, cfg).Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	for _, r := range rows {
		m[r.Key] = r.Value
	}
	return m
}

func TestKEKEpoch_KeyWritersRefusedOnStaleKEKHost(t *testing.T) {
	for name, run := range kekEpochWriters() {
		t.Run(name, func(t *testing.T) {
			chdirTemp(t)
			cfg, _, _ := kekFixture(t)
			certifiedInstall(t, cfg, false)
			if err := kekEpochDB(t, cfg).Create(&models.SystemMetadata{Key: encryption.KEKEpochMetadataKey, Value: "kep-rotated-elsewhere"}).Error; err != nil {
				t.Fatal(err)
			}
			dekBefore, err := os.ReadFile(cfg.Storage.Encryption.DEKPath)
			if err != nil {
				t.Fatal(err)
			}
			metaBefore := metadataSnapshot(t, cfg)

			out, err := captureOutput(t, func() error { return run(t, cfg) })
			if !errors.Is(err, encryption.ErrKEKEpochMismatch) {
				t.Fatalf("%s on a host whose KEK is not the database's: %v, want ErrKEKEpochMismatch (#4992)\n%s", name, err, out)
			}
			dekAfter, err := os.ReadFile(cfg.Storage.Encryption.DEKPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(dekBefore, dekAfter) {
				t.Fatalf("a refused %s rewrote dek.key", name)
			}
			if after := metadataSnapshot(t, cfg); !equalMaps(metaBefore, after) {
				t.Fatalf("a refused %s changed system_metadata:\nbefore %v\nafter  %v", name, metaBefore, after)
			}
		})
	}
}

// The same commands run on the database's current key set: the epoch is this
// host's, or a prepared change to this host's KEK committed its key files and
// not its epoch. The check must not refuse either.
func TestKEKEpoch_KeyWritersAcceptedOnCurrentKEK(t *testing.T) {
	for name, run := range kekEpochWriters() {
		for _, interrupted := range []bool{false, true} {
			sub := name
			if interrupted {
				sub += "/next-row-names-this-KEK"
			}
			t.Run(sub, func(t *testing.T) {
				chdirTemp(t)
				cfg, _, _ := kekFixture(t)
				certifiedInstall(t, cfg, false)
				own := kekEpochOf(t, &cfg.Storage.Encryption, testBaselinePassphrase)
				db := kekEpochDB(t, cfg)
				rows := []models.SystemMetadata{{Key: encryption.KEKEpochMetadataKey, Value: own}}
				if interrupted {
					rows = []models.SystemMetadata{{Key: encryption.KEKEpochMetadataKey, Value: "kep-before-the-change"}, {Key: "kek.epoch.next", Value: own}}
				}
				for _, r := range rows {
					if err := db.Create(&r).Error; err != nil {
						t.Fatal(err)
					}
				}
				if out, err := captureOutput(t, func() error { return run(t, cfg) }); err != nil {
					t.Fatalf("%s on the database's current key set: %v\n%s", name, err, out)
				}
			})
		}
	}
}

func equalMaps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}
