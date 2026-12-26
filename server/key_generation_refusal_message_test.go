package main

// The refusals fire in the default (flock) lock mode as well as under
// storage.encryption.key_dir_lock: database (KEYS-ROTATE-FIX-1 item 3), so
// their text must not present the database mode as a precondition.

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
)

func TestRefuseKeyGenerationOverEncryptedData_MessagesAreLockModeNeutral(t *testing.T) {
	cases := []struct {
		name     string
		seed     func(t *testing.T, db *gorm.DB)
		wantText string
	}{
		{
			name: "recorded DEK epoch",
			seed: func(t *testing.T, db *gorm.DB) {
				row := models.SystemMetadata{Key: encryption.DEKEpochMetadataKey, Value: "epoch", UpdatedAt: time.Now().UTC()}
				if err := db.Create(&row).Error; err != nil {
					t.Fatal(err)
				}
			},
			wantText: "already records a DEK epoch",
		},
		{
			name: "encrypted secret version",
			seed: func(t *testing.T, db *gorm.DB) {
				row := models.SecretVersion{SecretNodeID: 1, VersionNumber: 1, EncryptedValue: []byte("ciphertext")}
				if err := db.Create(&row).Error; err != nil {
					t.Fatal(err)
				}
			},
			wantText: "already holds encrypted secret versions",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := fuzzworld.OpenSQLite(t, "file:"+filepath.Join(t.TempDir(), "m.db"), 1)
			fuzzworld.Bootstrap(t, db)
			tc.seed(t, db)

			err := refuseKeyGenerationOverEncryptedDataIn(db, "dek.key")
			if err == nil {
				t.Fatal("a database holding encrypted data let a replica generate a new DEK")
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.wantText) {
				t.Fatalf("message %q does not say what happened (%q)", msg, tc.wantText)
			}
			if strings.Contains(msg, "key_dir_lock") {
				t.Errorf("message %q names key_dir_lock: it also fires in the default lock mode, so it must not be a precondition", msg)
			}
			if !strings.Contains(msg, "docs/multi-replica-keys.md") || !strings.Contains(msg, "restoring it from backup") {
				t.Errorf("message %q must say what to do (restore the key set, docs/multi-replica-keys.md)", msg)
			}
		})
	}
}
