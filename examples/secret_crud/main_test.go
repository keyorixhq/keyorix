package main

import (
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestRun_CleanSQLiteFile drives the example end to end against a fresh SQLite
// file, so a schema the store needs but the example does not create (every
// secret mutation writes audit rows) fails here and not on a reader's machine.
// A second run on the same file covers the "secret already exists" path.
func TestRun_CleanSQLiteFile(t *testing.T) {
	cfg := &config.Config{
		Locale: config.LocaleConfig{Language: "en", FallbackLanguage: "en"},
	}
	cfg.Storage.Database.Path = filepath.Join(t.TempDir(), "example.db")

	for i := 1; i <= 2; i++ {
		if err := run(cfg); err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
	}
}
