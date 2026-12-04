package admin

import (
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
)

// #5095 family sweep: an unreadable database is not "no audit schema yet"
// (which makes `admin init` print the unrecorded-by-design note and skip its
// audit event); the check returns the error.
func TestHasAuditSchema_UnreadableDatabaseFails(t *testing.T) {
	db := fuzzworld.OpenSQLite(t, "file:"+filepath.Join(t.TempDir(), "a.db"), 1)
	fuzzworld.Bootstrap(t, db)
	if migrated, err := hasAuditSchema(db); err != nil || !migrated {
		t.Fatalf("migrated database: (%v, %v), want (true, nil)", migrated, err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	if migrated, err := hasAuditSchema(db); err == nil {
		t.Fatalf("hasAuditSchema on an unreadable database = (%v, nil), want an error", migrated)
	}
}
