package admin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/sqlitepath"
)

// REVIEW-5577-DEEP-2 N1: config.Load keeps an absolute "file:" URI as
// written, so `admin init` must create the file it names. Before the fix it
// created <cwd>/file:<dir>/k.db, which config.Load then took for a database
// left at the place earlier releases used and refused.
func TestInitializeAdminDatabase_FileURICreatesTheFileItNames(t *testing.T) {
	canonical := filepath.Join(t.TempDir(), "data", "k.db")
	for _, spelling := range sqlitepath.URISpellings(canonical) {
		if file, ok := sqlitepath.DatabaseFile(spelling); !ok || file != canonical {
			continue
		}
		t.Run(spelling, func(t *testing.T) {
			cwd := t.TempDir()
			t.Chdir(cwd)
			t.Cleanup(func() { _ = os.RemoveAll(filepath.Dir(canonical)) })
			cfg := &config.Config{}
			cfg.Storage.Type = "sqlite"
			cfg.Storage.Database.Path = spelling

			if _, err := captureStdout(t, func() error { return initializeAdminDatabase(cfg) }); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(canonical)
			if err != nil {
				t.Fatalf("init must create the database the URI names at %s: %v", canonical, err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("database mode = %o, want 0600", info.Mode().Perm())
			}
			entries, err := os.ReadDir(cwd)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("init left entries in the working directory: %v", entries)
			}
		})
	}
}

// An in-memory database has no file to create.
func TestInitializeAdminDatabase_InMemoryCreatesNoFile(t *testing.T) {
	for _, p := range []string{":memory:", "file::memory:", "file:k.db?mode=memory"} {
		cwd := t.TempDir()
		t.Chdir(cwd)
		cfg := &config.Config{}
		cfg.Storage.Type = "sqlite"
		cfg.Storage.Database.Path = p
		if _, err := captureStdout(t, func() error { return initializeAdminDatabase(cfg) }); err != nil {
			t.Fatalf("%q: %v", p, err)
		}
		entries, err := os.ReadDir(cwd)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("%q: init created %v", p, entries)
		}
	}
}
