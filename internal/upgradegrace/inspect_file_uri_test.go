package upgradegrace

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/sqlitepath"
)

// REVIEW-5577-DEEP-2 N1: config.Load keeps an absolute "file:" URI as
// written, so Inspect must look for the file it names. Before the fix it
// stat'ed the raw string, found nothing and read an upgraded deployment as a
// fresh install. For every absolute spelling Inspect must agree with the
// plain path of the same file.
func TestInspect_FileURIAgreesWithThePlainPath(t *testing.T) {
	canonical := filepath.Join(t.TempDir(), "k.db")
	if err := os.WriteFile(canonical, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	plain := &config.Config{}
	plain.Storage.Type = "local"
	plain.Storage.Database.Path = canonical
	want := Inspect(plain)
	if want.Why == "this is a fresh install (no database yet)" {
		t.Fatalf("the plain path must see the existing file, got %+v", want)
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
