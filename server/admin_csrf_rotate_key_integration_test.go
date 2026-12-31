package main

// admin_csrf_rotate_key_integration_test.go drives `keyorix-server admin
// rotate-csrf-key` with --confirm and --dry-run (CSRF-ROTATE-KEY-DRYRUN-1) the
// way an operator does: the real binary, a real config written by `admin init`,
// a real SQLite database file, no network.

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

func TestAdminRotateCSRFKey_ConfirmAndDryRun_RealBinary_SQLite(t *testing.T) {
	bin := buildServerBinary(t)
	dir := t.TempDir()
	env := append(baseEnv(dir), "KEYORIX_MASTER_PASSWORD=test-passphrase-sqlite")
	if out, err := runAdmin(t, bin, dir, env, "init", "--config", "./keyorix.yaml"); err != nil {
		t.Fatalf("admin init failed: %v\n%s", err, out)
	}
	adminEncryptionInit(t, bin, dir, env)

	withDB := func(fn func(db *gorm.DB)) {
		db, err := gorm.Open(sqlite.Open(filepath.Join(dir, "keyorix.db")), &gorm.Config{})
		if err != nil {
			t.Fatalf("open db: %v", err)
		}
		defer func() {
			if sqlDB, err := db.DB(); err == nil {
				_ = sqlDB.Close()
			}
		}()
		fn(db)
	}
	type ringDoc struct {
		Keys []struct {
			ID  string `json:"id"`
			Key string `json:"key"`
		} `json:"keys"`
	}
	readRing := func() (raw string, doc ringDoc) {
		withDB(func(db *gorm.DB) {
			var row models.SystemMetadata
			if err := db.Where(&models.SystemMetadata{Key: "csrf_hmac_keyring"}).First(&row).Error; err != nil {
				t.Fatalf("read ring: %v", err)
			}
			raw = row.Value
		})
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatalf("ring row is not JSON: %v", err)
		}
		return raw, doc
	}
	countEvents := func(eventType string) (n int64) {
		withDB(func(db *gorm.DB) {
			if err := db.Model(&models.AuditEvent{}).Where("event_type = ?", eventType).Count(&n).Error; err != nil {
				t.Fatalf("count audit events: %v", err)
			}
		})
		return n
	}
	// What a server's first request with a session cookie stores: one key.
	withDB(func(db *gorm.DB) {
		seed := `{"keys":[{"id":"00000001","key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}]}`
		if err := db.Save(&models.SystemMetadata{Key: "csrf_hmac_keyring", Value: seed}).Error; err != nil {
			t.Fatalf("seed ring: %v", err)
		}
	})
	seedRaw, _ := readRing()

	// Without --confirm: refused, nothing changes.
	out, err := runAdmin(t, bin, dir, env, "rotate-csrf-key", "--config", "./keyorix.yaml")
	if err == nil || !strings.Contains(out, "--confirm") {
		t.Fatalf("without --confirm: err %v\n%s", err, out)
	}
	if raw, _ := readRing(); raw != seedRaw {
		t.Fatalf("a refused run changed the ring")
	}

	out, err = runAdmin(t, bin, dir, env, "rotate-csrf-key", "--config", "./keyorix.yaml", "--dry-run")
	if err != nil || !strings.Contains(out, "dry run, nothing changed") || !strings.Contains(out, "key 00000001 becomes the previous one") {
		t.Fatalf("dry run: err %v\n%s", err, out)
	}
	if raw, _ := readRing(); raw != seedRaw {
		t.Fatalf("--dry-run changed the ring")
	}
	if n := countEvents("admin.csrf.rotate_key"); n != 0 {
		t.Fatalf("--dry-run wrote %d audit event(s)", n)
	}

	for round, wantPrevious := range []string{"00000001", ""} {
		out, err = runAdmin(t, bin, dir, env, "rotate-csrf-key", "--config", "./keyorix.yaml", "--confirm")
		if err != nil {
			t.Fatalf("rotation %d failed: %v\n%s", round+1, err, out)
		}
		_, doc := readRing()
		if len(doc.Keys) != 2 {
			t.Fatalf("rotation %d: ring has %d keys, want 2", round+1, len(doc.Keys))
		}
		if wantPrevious != "" && doc.Keys[1].ID != wantPrevious {
			t.Fatalf("rotation %d: previous key %s, want %s", round+1, doc.Keys[1].ID, wantPrevious)
		}
		if wantPrevious == "" && doc.Keys[1].ID == "00000001" {
			t.Fatalf("rotation %d: the oldest key was not dropped", round+1)
		}
		for _, k := range doc.Keys {
			if strings.Contains(out, k.Key) {
				t.Fatalf("rotation %d: output contains key material", round+1)
			}
		}
	}
	if n := countEvents("admin.csrf.rotate_key"); n != 2 {
		t.Fatalf("audit events: %d, want 2", n)
	}

	// A row that does not parse is refused with a reason and kept as it is.
	withDB(func(db *gorm.DB) {
		if err := db.Save(&models.SystemMetadata{Key: "csrf_hmac_keyring", Value: "not json"}).Error; err != nil {
			t.Fatalf("damage ring: %v", err)
		}
	})
	out, err = runAdmin(t, bin, dir, env, "rotate-csrf-key", "--config", "./keyorix.yaml", "--confirm")
	if err == nil || !strings.Contains(out, "cannot be read") {
		t.Fatalf("damaged row: err %v\n%s", err, out)
	}
	if raw, _ := func() (string, ringDoc) {
		var raw string
		withDB(func(db *gorm.DB) {
			var row models.SystemMetadata
			if err := db.Where(&models.SystemMetadata{Key: "csrf_hmac_keyring"}).First(&row).Error; err != nil {
				t.Fatalf("read ring: %v", err)
			}
			raw = row.Value
		})
		return raw, ringDoc{}
	}(); raw != "not json" {
		t.Fatalf("the damaged row was overwritten: %q", raw)
	}
}
