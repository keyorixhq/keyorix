package encryption

// dek_epoch_seed_any_dek_test.go (KEY-EPOCH-TAILS-1 item 1): a database with
// no dek.epoch row and no encrypted secret version used to seed the epoch
// under whatever DEK the first server loaded, because the seed probe read
// secret_versions only. A database whose only encrypted rows are reset tokens
// (or MFA secrets) then accepted a wrong DEK once and recorded it as the truth.
// The seed must now verify this DEK against a row of every swept table that
// holds one, on SQLite and on PostgreSQL alike.

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
	"gorm.io/gorm"
)

type seedAnyDEKBackend struct {
	name string
	open func(t *testing.T) *gorm.DB
}

func seedAnyDEKBackends() []seedAnyDEKBackend {
	return []seedAnyDEKBackend{
		{"sqlite", func(t *testing.T) *gorm.DB {
			db := fuzzworld.OpenSQLite(t, "file:"+filepath.Join(t.TempDir(), "seed.db"), 1)
			fuzzworld.Bootstrap(t, db)
			return db
		}},
		{"postgres", func(t *testing.T) *gorm.DB {
			db := fuzzworld.OpenPostgres(t, "dekseed")
			if db == nil {
				t.Skip("SKIP: KEYORIX_TEST_PG_DSN not set: the PostgreSQL half of the seed check was NOT run")
			}
			fuzzworld.Bootstrap(t, db)
			t.Cleanup(func() {
				if s, err := db.DB(); err == nil {
					_ = s.Close()
				}
			})
			return db
		}},
	}
}

// seedAnyDEKRows writes the database's only encrypted rows, under owner's DEK.
type seedAnyDEKRows func(t *testing.T, db *gorm.DB, owner *Service)

func writeResetTokenOnly(t *testing.T, db *gorm.DB, owner *Service) {
	t.Helper()
	uid := uint(7)
	enc, meta, err := owner.EncryptSecretWithAAD([]byte("reset token"), PasswordResetTokenAAD(uid))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.PasswordReset{UserID: uid, Token: "hash-seed-any-dek", EncryptedToken: enc, TokenMetadata: models.JSON(meta)}).Error; err != nil {
		t.Fatal(err)
	}
}

func writeMFAOnly(t *testing.T, db *gorm.DB, owner *Service) {
	t.Helper()
	enc, _, err := owner.EncryptSecretWithAAD([]byte("JBSWY3DPEHPK3PXP"), MFASecretAAD(9))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.MFASecret{UserID: 9, SecretEnc: enc}).Error; err != nil {
		t.Fatal(err)
	}
}

// writeVersionBehindPlaintext writes one encrypted secret version followed by
// more plaintext versions (written while encryption was disabled) than one
// probe page holds, so the encrypted one is not among the newest page.
func writeVersionBehindPlaintext(t *testing.T, db *gorm.DB, owner *Service) {
	t.Helper()
	node := &models.SecretNode{ProjectID: 1, Name: "seed-any-dek", IsSecret: true}
	if err := db.Create(node).Error; err != nil {
		t.Fatal(err)
	}
	enc, meta, err := owner.EncryptSecretWithAAD([]byte("v1"), SecretAAD(node.ID, node.ProjectID, 1))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.SecretVersion{SecretNodeID: node.ID, VersionNumber: 1, EncryptedValue: enc, EncryptionMetadata: models.JSON(meta)}).Error; err != nil {
		t.Fatal(err)
	}
	for v := 2; v <= 60; v++ {
		if err := db.Create(&models.SecretVersion{SecretNodeID: node.ID, VersionNumber: v, EncryptedValue: []byte("plain"), EncryptionMetadata: models.JSON(`{}`)}).Error; err != nil {
			t.Fatal(err)
		}
	}
}

func TestDEKEpoch_SeedRefusesWrongDEKWithoutSecretVersions(t *testing.T) {
	for _, be := range seedAnyDEKBackends() {
		for _, tc := range []struct {
			name  string
			write seedAnyDEKRows
		}{
			{"reset tokens only", writeResetTokenOnly},
			{"mfa secrets only", writeMFAOnly},
			{"encrypted version behind a page of plaintext versions", writeVersionBehindPlaintext},
		} {
			t.Run(be.name+"/"+tc.name, func(t *testing.T) {
				db := be.open(t)
				owner := newPasswordService(t, t.TempDir(), staleMarkerPass)
				stranger := newPasswordService(t, t.TempDir(), staleMarkerPass)
				tc.write(t, db, owner)

				err := stranger.StartDEKEpochGuard(db, nil)
				if !errors.Is(err, ErrDEKEpochMismatch) {
					t.Fatalf("a DEK that cannot decrypt the database's rows seeded the epoch: got %v, want ErrDEKEpochMismatch", err)
				}
				if v, found := epochValue(t, db); found {
					t.Fatalf("refused start left a DEK epoch %q behind", v)
				}

				// Control: the DEK the rows are under starts and seeds its own epoch.
				if err := owner.StartDEKEpochGuard(db, nil); err != nil {
					t.Fatalf("the DEK the rows are under was refused: %v", err)
				}
				if v, found := epochValue(t, db); !found || v != fingerprintOf(t, owner) {
					t.Fatalf("epoch = %q (found=%v), want the owner's fingerprint", v, found)
				}
			})
		}
	}
}

// A database with no DEK-encrypted row of any kind seeds under any DEK: a
// fresh database, and one whose only values are plaintext a disabled
// encryption passed through (no ciphertext envelope, so under no DEK).
func TestDEKEpoch_SeedsWhenNoRowIsDEKEncrypted(t *testing.T) {
	for _, be := range seedAnyDEKBackends() {
		for _, tc := range []struct {
			name  string
			write func(t *testing.T, db *gorm.DB)
		}{
			{"fresh database", func(*testing.T, *gorm.DB) {}},
			{"plaintext JSON credential only", func(t *testing.T, db *gorm.DB) {
				if err := db.Create(&models.PasswordReset{UserID: 3, Token: "hash-plain", EncryptedToken: []byte(`{"username":"u","password":"p"}`)}).Error; err != nil {
					t.Fatal(err)
				}
			}},
		} {
			t.Run(be.name+"/"+tc.name, func(t *testing.T) {
				db := be.open(t)
				svc := newPasswordService(t, t.TempDir(), staleMarkerPass)
				tc.write(t, db)
				if err := svc.StartDEKEpochGuard(db, nil); err != nil {
					t.Fatalf("a database with no DEK-encrypted row refused to seed: %v", err)
				}
				if v, found := epochValue(t, db); !found || v != fingerprintOf(t, svc) {
					t.Fatalf("epoch = %q (found=%v), want this server's fingerprint", v, found)
				}
			})
		}
	}
}
