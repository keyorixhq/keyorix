package docsdrift

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// migratecheck's main.go is excluded from every default build (//go:build ignore),
// so its own tests do not run under `go test ./...`. This keeps its list of columns
// a restore deliberately does not carry over in step with the docs that name them
// (#4923: secret_versions.cache_epoch was missing from both).
func TestMigratecheckDeliberateColumns_AreDocumented(t *testing.T) {
	root := repoRoot(t)
	src, err := os.ReadFile(filepath.Join(root, "scripts/migrate/migratecheck/main.go"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`deliberateColumns\s*=\s*map\[string\]bool\{([^}]*)\}`).FindSubmatch(src)
	if m == nil {
		t.Fatal("deliberateColumns literal not found in scripts/migrate/migratecheck/main.go")
	}
	cols := regexp.MustCompile(`"([a-z_]+\.[a-z_]+)"`).FindAllStringSubmatch(string(m[1]), -1)
	if len(cols) == 0 {
		t.Fatal("no columns parsed from deliberateColumns")
	}
	docs := []string{
		"docs/SELF_HOSTING.md",
		"docs/operator/drill-sqlite-to-postgres.md",
		"scripts/migrate/sqlite-to-pg-check.sh",
	}
	for _, d := range docs {
		b, err := os.ReadFile(filepath.Join(root, d))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cols {
			if !strings.Contains(string(b), c[1]) {
				t.Errorf("%s does not mention %s, which migratecheck's deliberateColumns exempts", d, c[1])
			}
		}
	}
}
