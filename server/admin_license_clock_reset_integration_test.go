package main

// admin_license_clock_reset_integration_test.go drives `keyorix-server admin
// license-clock-reset` (#5820) the way an operator does: the real binary, a real config
// written by `admin init`, a real SQLite database file, no network.

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/license"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

func TestAdminLicenseClockReset_RealBinary_SQLite(t *testing.T) {
	bin := buildServerBinary(t)
	dir := t.TempDir()
	env := append(baseEnv(dir), "KEYORIX_MASTER_PASSWORD=test-passphrase-sqlite")
	if out, err := runAdmin(t, bin, dir, env, "init", "--config", "./keyorix.yaml"); err != nil {
		t.Fatalf("admin init failed: %v\n%s", err, out)
	}
	adminEncryptionInit(t, bin, dir, env)

	openDB := func() *gorm.DB {
		db, err := gorm.Open(sqlite.Open(filepath.Join(dir, "keyorix.db")), &gorm.Config{})
		if err != nil {
			t.Fatalf("open db: %v", err)
		}
		t.Cleanup(func() {
			if sqlDB, err := db.DB(); err == nil {
				_ = sqlDB.Close()
			}
		})
		return db
	}
	closeDB := func(db *gorm.DB) {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	}
	readMark := func() string {
		db := openDB()
		defer closeDB(db)
		var row models.SystemMetadata
		if err := db.Where(&models.SystemMetadata{Key: license.ClockMarkKey}).First(&row).Error; err != nil {
			t.Fatalf("read mark: %v", err)
		}
		return row.Value
	}
	countEvents := func() int64 {
		db := openDB()
		defer closeDB(db)
		var n int64
		if err := db.Model(&models.AuditEvent{}).Where("event_type = ?", "admin.license_clock_reset").Count(&n).Error; err != nil {
			t.Fatalf("count audit events: %v", err)
		}
		return n
	}

	// No mark recorded: nothing to do, no audit event.
	out, err := runAdmin(t, bin, dir, env, "license-clock-reset", "--config", "./keyorix.yaml")
	if err != nil || !strings.Contains(out, "no licence clock mark is recorded") {
		t.Fatalf("no mark: err %v\n%s", err, out)
	}

	// A jump three years ahead was recorded.
	future := time.Now().UTC().Add(3 * 365 * 24 * time.Hour).Format(time.RFC3339Nano)
	db := openDB()
	if err := db.Save(&models.SystemMetadata{Key: license.ClockMarkKey, Value: future}).Error; err != nil {
		t.Fatalf("seed mark: %v", err)
	}
	closeDB(db)

	out, err = runAdmin(t, bin, dir, env, "license-clock-reset", "--config", "./keyorix.yaml", "--dry-run")
	if err != nil || !strings.Contains(out, "dry run, nothing changed") || !strings.Contains(out, "lowering the licence clock mark") {
		t.Fatalf("dry run: err %v\n%s", err, out)
	}
	if got := readMark(); got != future {
		t.Fatalf("dry run changed the mark: %s", got)
	}
	if n := countEvents(); n != 0 {
		t.Fatalf("dry run wrote %d audit event(s)", n)
	}

	before := time.Now().UTC()
	out, err = runAdmin(t, bin, dir, env, "license-clock-reset", "--config", "./keyorix.yaml")
	if err != nil {
		t.Fatalf("reset failed: %v\n%s", err, out)
	}
	got, perr := time.Parse(time.RFC3339Nano, readMark())
	if perr != nil || got.Before(before.Add(-time.Second)) || got.After(time.Now().UTC().Add(time.Second)) {
		t.Fatalf("after the reset the mark is %v (%v), want the host clock", got, perr)
	}

	db = openDB()
	var ev models.AuditEvent
	if err := db.Where("event_type = ?", "admin.license_clock_reset").First(&ev).Error; err != nil {
		t.Fatalf("expected an admin.license_clock_reset audit event: %v", err)
	}
	closeDB(db)
	if ev.ActorType != "admin_cli" || !strings.Contains(ev.Description, "lowering the licence clock mark") {
		t.Errorf("audit event actor %q description %q", ev.ActorType, ev.Description)
	}

	// Run again: the mark is no longer ahead, nothing changes and nothing more is audited.
	out, err = runAdmin(t, bin, dir, env, "license-clock-reset", "--config", "./keyorix.yaml")
	if err != nil || !strings.Contains(out, "is not ahead of the host clock") {
		t.Fatalf("second run: err %v\n%s", err, out)
	}
	if n := countEvents(); n != 1 {
		t.Fatalf("audit events after the second run: %d, want 1", n)
	}
}
