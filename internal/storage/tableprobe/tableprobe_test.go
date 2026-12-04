package tableprobe_test

import (
	"path/filepath"
	"testing"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/tableprobe"
	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
)

// exercise runs the decision table on one database: a present table (by model
// and by name), an absent one, an absent one inside a transaction that must
// stay usable, a dry-run session, and a closed database. The last two are the
// cases gorm's HasTable answers "absent" for (#5095).
func exercise(t *testing.T, db *gorm.DB) {
	t.Helper()
	if err := db.AutoMigrate(&models.SystemMetadata{}); err != nil {
		t.Fatal(err)
	}
	for _, table := range []any{&models.SystemMetadata{}, "system_metadata"} {
		if ok, err := tableprobe.Exists(db, table); err != nil || !ok {
			t.Fatalf("present table %v: got (%v, %v), want (true, nil)", table, ok, err)
		}
	}
	if ok, err := tableprobe.Exists(db, &models.TLSCA{}); err != nil || ok {
		t.Fatalf("absent table: got (%v, %v), want (false, nil)", ok, err)
	}
	if err := db.Transaction(func(tx *gorm.DB) error {
		if ok, err := tableprobe.Exists(tx, "no_such_table_here"); err != nil || ok {
			t.Fatalf("absent table in a transaction: got (%v, %v), want (false, nil)", ok, err)
		}
		return tx.Create(&models.SystemMetadata{Key: "tableprobe", Value: "1"}).Error
	}); err != nil {
		t.Fatalf("the transaction is unusable after probing an absent table: %v", err)
	}
	if _, err := tableprobe.Exists(db.Session(&gorm.Session{DryRun: true}), &models.SystemMetadata{}); err == nil {
		t.Fatal("dry-run session: want an error, got none")
	}
	// HasColumn (#5111): present, absent column, absent table, dry run.
	for _, table := range []any{&models.SystemMetadata{}, "system_metadata"} {
		if ok, err := tableprobe.HasColumn(db, table, "value"); err != nil || !ok {
			t.Fatalf("present column %v: got (%v, %v), want (true, nil)", table, ok, err)
		}
		if ok, err := tableprobe.HasColumn(db, table, "no_such_column"); err != nil || ok {
			t.Fatalf("absent column %v: got (%v, %v), want (false, nil)", table, ok, err)
		}
	}
	if ok, err := tableprobe.HasColumn(db, "no_such_table_here", "value"); err != nil || ok {
		t.Fatalf("column of an absent table: got (%v, %v), want (false, nil)", ok, err)
	}
	if _, err := tableprobe.HasColumn(db.Session(&gorm.Session{DryRun: true}), "system_metadata", "value"); err == nil {
		t.Fatal("HasColumn on a dry-run session: want an error, got none")
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	if !db.Migrator().HasTable(&models.SystemMetadata{}) {
		t.Log("premise holds: gorm's HasTable reads a closed database as \"table absent\"")
	}
	if ok, err := tableprobe.Exists(db, &models.SystemMetadata{}); err == nil || ok {
		t.Fatalf("closed database: got (%v, %v), want (false, error)", ok, err)
	}
	if ok, err := tableprobe.HasColumn(db, "system_metadata", "value"); err == nil || ok {
		t.Fatalf("HasColumn on a closed database: got (%v, %v), want (false, error)", ok, err)
	}
}

func TestExists_SQLite(t *testing.T) {
	exercise(t, fuzzworld.OpenSQLite(t, "file:"+filepath.Join(t.TempDir(), "p.db"), 1))
}

func TestExists_Postgres(t *testing.T) {
	db := fuzzworld.OpenPostgres(t, "tableprobe")
	if db == nil {
		t.Skip(fuzzworld.PGDSNEnv + " not set")
	}
	exercise(t, db)
}
