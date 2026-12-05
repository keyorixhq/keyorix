package main

// fail_open_table_checks_test.go: #5095's family sweep, server side. gorm's
// HasTable reads a database it cannot query as "no table"; these decisions
// must fail instead.

import (
	"path/filepath"
	"testing"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
	"github.com/keyorixhq/keyorix/internal/upgradegrace"
)

// closedBootstrappedDB is a migrated database whose connection is closed:
// every query fails, the catalog's included.
func closedBootstrappedDB(t *testing.T) *gorm.DB {
	t.Helper()
	db := fuzzworld.OpenSQLite(t, "file:"+filepath.Join(t.TempDir(), "a.db"), 1)
	fuzzworld.Bootstrap(t, db)
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	return db
}

// Generating a new DEK is refused unless the database is known to hold no DEK
// epoch and no encrypted rows; an unreadable one is not known to.
func TestRefuseKeyGenerationOverEncryptedData_UnreadableDatabaseRefuses(t *testing.T) {
	if err := refuseKeyGenerationOverEncryptedDataIn(closedBootstrappedDB(t), "dek.key"); err == nil {
		t.Fatal("an unreadable database let a replica generate a new DEK")
	}
}

// The green side: a reachable database without an epoch or secret versions
// (fresh) still lets the first replica generate its DEK.
func TestRefuseKeyGenerationOverEncryptedData_FreshDatabaseAllows(t *testing.T) {
	db := fuzzworld.OpenSQLite(t, "file:"+filepath.Join(t.TempDir(), "f.db"), 1)
	if err := refuseKeyGenerationOverEncryptedDataIn(db, "dek.key"); err != nil {
		t.Fatalf("fresh database: %v", err)
	}
	fuzzworld.Bootstrap(t, db)
	if err := refuseKeyGenerationOverEncryptedDataIn(db, "dek.key"); err != nil {
		t.Fatalf("migrated, empty database: %v", err)
	}
}

// An unreadable database is not a fresh install and grants no grace period.
func TestADR112StateFromDB_UnreadableDatabaseFailsClosed(t *testing.T) {
	st := upgradegrace.FromDB(closedBootstrappedDB(t))
	if !st.FailClosed {
		t.Fatalf("unreadable database: state %+v, want failClosed", st)
	}
}
