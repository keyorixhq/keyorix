package upgradegrace

import (
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/sqlitepath"
	appstorage "github.com/keyorixhq/keyorix/internal/storage"
)

// REVIEW-5577-DEEP-2 N1: config.Load keeps an absolute "file:" URI as
// written, so Inspect must look for the file it names. Before the fix it
// stat'ed the raw string, found nothing and read an upgraded deployment as a
// fresh install. For every absolute spelling Inspect must agree with the
// plain path of the same file.
func TestInspect_FileURIAgreesWithThePlainPath(t *testing.T) {
	canonical := filepath.Join(t.TempDir(), "k.db")
	plain := &config.Config{}
	plain.Storage.Type = "local"
	plain.Storage.Database.Path = canonical
	// An upgraded deployment: its database already has a user.
	db, err := appstorage.OpenGormDB(plain)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY)").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("INSERT INTO users (id) VALUES (1)").Error; err != nil {
		t.Fatal(err)
	}
	closeGormDB(db)
	want := Inspect(plain)
	if want.Fresh || want.FailClosed {
		t.Fatalf("the plain path must read the deployment as upgraded, got %+v", want)
	}
	for _, spelling := range sqlitepath.URISpellings(canonical) {
		if file, ok := sqlitepath.DatabaseFile(spelling); !ok || file != canonical {
			continue
		}
		t.Run(spelling, func(t *testing.T) {
			t.Chdir(t.TempDir())
			cfg := &config.Config{}
			cfg.Storage.Type = "local"
			cfg.Storage.Database.Path = spelling
			if got := Inspect(cfg); got != want {
				t.Fatalf("Inspect(%q) = %+v, want %+v (the plain path of the same file)", spelling, got, want)
			}
		})
	}
}
