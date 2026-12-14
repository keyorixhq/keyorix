package startup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/sqlitepath"
)

// absoluteFileURISpellings are the sqlitepath.URISpellings of canonical that
// config.Load keeps as written (every spelling naming canonical itself; the
// relative "file:<base>" one is anchored to the config directory instead).
func absoluteFileURISpellings(t *testing.T, canonical string) []string {
	t.Helper()
	var out []string
	for _, s := range sqlitepath.URISpellings(canonical) {
		if file, ok := sqlitepath.DatabaseFile(s); ok && file == canonical {
			out = append(out, s)
		}
	}
	if len(out) < 4 {
		t.Fatalf("expected at least 4 absolute spellings of %s, got %q", canonical, out)
	}
	return out
}

// fileURIDatabaseConfig writes a config whose storage.database.path is dbPath
// and whose key material exists at 0600, so only the database is judged.
func fileURIDatabaseConfig(t *testing.T, dir, dbPath string, explicitCheck bool) string {
	t.Helper()
	dek := filepath.Join(dir, "dek.key")
	salt := filepath.Join(dir, "kek.salt")
	if err := os.WriteFile(dek, make([]byte, 60), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(salt, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	body := "storage:\n" +
		"  type: local\n" +
		"  database:\n" +
		"    path: '" + dbPath + "'\n" +
		"  encryption:\n" +
		"    enabled: true\n" +
		"    dek_path: " + dek + "\n" +
		"    salt_path: " + salt + "\n"
	if explicitCheck {
		body += "security:\n  enable_file_permission_check: true\n"
	}
	configPath := filepath.Join(dir, "keyorix.yaml")
	writeConfig(t, configPath, body)
	if err := os.Chmod(configPath, 0o600); err != nil {
		t.Fatal(err)
	}
	return configPath
}

// REVIEW-5577-DEEP-2 N1: config.Load keeps an absolute "file:" URI as
// written, so startup validation must judge the file it names. Before the fix
// validateDatabase refused it as "unsafe or relative" (the server did not
// start) and the permission audit looked for <cwd>/file:<dir>/k.db, treating
// the real database as not yet created.
func TestValidateStartup_FileURIDatabaseJudgesTheFileItNames(t *testing.T) {
	root := t.TempDir()
	// A space and a literal "%" exercise the URI decoding.
	dataDir := filepath.Join(root, "da ta%zz")
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		t.Fatal(err)
	}
	canonical := filepath.Join(dataDir, "k.db")
	for _, spelling := range absoluteFileURISpellings(t, canonical) {
		t.Run(spelling, func(t *testing.T) {
			t.Chdir(t.TempDir())
			if err := os.WriteFile(canonical, []byte("sqlite"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Remove(canonical) })

			tolerant := fileURIDatabaseConfig(t, t.TempDir(), spelling, false)
			res, err := ValidateStartupTolerant(tolerant, false)
			if err != nil {
				t.Fatalf("an existing 0600 database named by %q must pass tolerant validation: %v", spelling, err)
			}
			for _, w := range res.Warnings {
				if strings.Contains(w, "does not exist") {
					t.Fatalf("the database at %s exists, got warning %q", canonical, w)
				}
			}

			strict := fileURIDatabaseConfig(t, t.TempDir(), spelling, true)
			if _, err := ValidateStartup(strict, false); err != nil {
				t.Fatalf("an existing 0600 database named by %q must pass strict validation: %v", spelling, err)
			}

			if err := os.Chmod(canonical, 0o644); err != nil {
				t.Fatal(err)
			}
			_, err = ValidateStartup(strict, false)
			if err == nil {
				t.Fatalf("a world-readable database named by %q must fail strict validation", spelling)
			}
			if !strings.Contains(err.Error(), canonical) {
				t.Fatalf("the refusal must name the real file %s, got: %v", canonical, err)
			}
			if _, err := os.Stat(filepath.Join(".", "file:")); !os.IsNotExist(err) {
				t.Fatalf("validation must not create a file: entry in the working directory (stat err %v)", err)
			}
		})
	}
}

// An in-memory database has no file to reach or lock down.
func TestValidateDatabase_InMemorySkipsTheFileChecks(t *testing.T) {
	cfg := &config.Config{}
	for _, p := range []string{":memory:", "file::memory:", "file:/x/k.db?mode=memory"} {
		cfg.Storage.Database.Path = p
		res := &ValidationResult{}
		if err := validateDatabase(cfg, res); err != nil {
			t.Fatalf("%q: %v", p, err)
		}
		if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "in-memory") {
			t.Fatalf("%q: want one in-memory skip warning, got %q", p, res.Warnings)
		}
	}
}
