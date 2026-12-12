package admin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/storage"
)

// TestOfflineOpeners_MetacharPathOpensTheNamedFile pins the class sweep for
// "a configured database path is spliced into a SQLite URI unescaped": the two
// openers every offline admin command (backup, verify-audit, rotate-kek,
// accept-loss, audit repair) reaches, the storage factory (a plain path, no
// "file:" URI) and auditverify's read-only opener (an escaped URI), must open
// exactly the file named for a path holding '#', '%' or a space, and create no
// database at the truncated or decoded name.
func TestOfflineOpeners_MetacharPathOpensTheNamedFile(t *testing.T) {
	for _, dirName := range []string{"srv#1", "srv%41", "srv x"} {
		t.Run(dirName, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, dirName)
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			dbPath := filepath.Join(dir, "secrets.db")
			cfg := &config.Config{Storage: config.StorageConfig{
				Type:     "local",
				Database: config.DatabaseConfig{Path: dbPath},
			}}

			db, err := storage.OpenGormDB(cfg)
			if err != nil {
				t.Fatalf("OpenGormDB(%q): %v", dbPath, err)
			}
			if err := db.Exec("CREATE TABLE marker (id INTEGER)").Error; err != nil {
				t.Fatal(err)
			}
			if sqlDB, err := db.DB(); err == nil {
				_ = sqlDB.Close()
			}
			if _, err := os.Stat(dbPath); err != nil {
				t.Fatalf("the storage factory did not create the named file %q: %v", dbPath, err)
			}

			ro, err := auditverify.OpenSQLiteReadOnlyInPlace(dbPath)
			if err != nil {
				t.Fatalf("OpenSQLiteReadOnlyInPlace(%q): %v", dbPath, err)
			}
			_ = ro.Close()

			// Nothing was born at the truncated or decoded spelling.
			entries, err := os.ReadDir(root)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Name() != dirName {
				t.Fatalf("stray entries beside %q in %s: %v", dirName, root, entries)
			}
			if inner, _ := os.ReadDir(dir); len(inner) == 0 {
				t.Fatalf("no database file in %s", dir)
			}
		})
	}
}
