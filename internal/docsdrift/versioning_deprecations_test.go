package docsdrift

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// aliasRow matches one `{"old.path", "new.path"},` row of deprecatedSettingAliases.
var aliasRow = regexp.MustCompile(`(?m)^\s*\{"([^"]+)",\s*"([^"]+)"\},\s*$`)

// TestVersioningDoc_ListsEveryDeprecatedConfigAlias fails when a deprecated config
// key in internal/config/insecure_settings_aliases.go is missing from the
// "Current deprecations" table in docs/VERSIONING.md. It reads the Go source as
// text: the slice is unexported, and this package holds docs checks only. It does
// NOT check CLI flags or formats (those rows are maintained by hand); it states
// that limit so a green run is not read as "the whole table is complete".
func TestVersioningDoc_ListsEveryDeprecatedConfigAlias(t *testing.T) {
	root := repoRoot(t)
	src, err := os.ReadFile(filepath.Join(root, "internal", "config", "insecure_settings_aliases.go"))
	if err != nil {
		t.Fatal(err)
	}
	doc := readDoc(t, "docs/VERSIONING.md")

	rows := aliasRow.FindAllStringSubmatch(string(src), -1)
	if len(rows) == 0 {
		t.Fatal("found no deprecatedSettingAliases rows: the regexp no longer matches the source layout")
	}
	for _, r := range rows {
		oldKey, newKey := r[1], r[2]
		if !strings.Contains(doc, "`"+oldKey+"`") || !strings.Contains(doc, "`"+newKey+"`") {
			t.Errorf("docs/VERSIONING.md section 4 does not list deprecated key %q -> %q", oldKey, newKey)
		}
	}
}

var (
	ignoredBlock = regexp.MustCompile(`(?s)var ignoredSettingPaths = \[\]string\{(.*?)\n\}`)
	quotedKey    = regexp.MustCompile(`(?m)^\s*"([^"]+)",\s*(//.*)?$`)
)

// deprecatedKeysInCode returns every deprecated config key the code knows: the old
// name of each alias and each ignored (no replacement) path.
func deprecatedKeysInCode(t *testing.T) (aliases, ignored []string) {
	t.Helper()
	src, err := os.ReadFile(filepath.Join(repoRoot(t), "internal", "config", "insecure_settings_aliases.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range aliasRow.FindAllStringSubmatch(string(src), -1) {
		aliases = append(aliases, r[1])
	}
	block := ignoredBlock.FindStringSubmatch(string(src))
	if block == nil {
		t.Fatal("found no ignoredSettingPaths block: the regexp no longer matches the source layout")
	}
	for _, r := range quotedKey.FindAllStringSubmatch(block[1], -1) {
		ignored = append(ignored, r[1])
	}
	if len(aliases) == 0 || len(ignored) == 0 {
		t.Fatalf("parsed %d aliases and %d ignored keys: the regexps no longer match the source layout", len(aliases), len(ignored))
	}
	return aliases, ignored
}

// hasTableRow reports whether doc has a table row whose first cell starts with `key`.
func hasTableRow(doc, key string) bool {
	return strings.Contains(doc, "\n| `"+key+"`")
}

// TestVersioningDoc_ListsEveryIgnoredConfigKey fails when a key in ignoredSettingPaths
// (deprecated, no replacement) has no row of its own in docs/VERSIONING.md section 4.
func TestVersioningDoc_ListsEveryIgnoredConfigKey(t *testing.T) {
	_, ignored := deprecatedKeysInCode(t)
	doc := readDoc(t, "docs/VERSIONING.md")
	for _, k := range ignored {
		if !hasTableRow(doc, k) {
			t.Errorf("docs/VERSIONING.md section 4 has no table row for ignored (deprecated) key %q", k)
		}
	}
}

// TestVersioningDoc_ListsEveryDeprecatedKeyNamedInUpgradingFragments fails when a
// docs/upgrading.d/*.md fragment names (in backticks) a deprecated config key, alias
// or ignored, that has no row in docs/VERSIONING.md section 4. It only knows keys the
// code lists as deprecated; a fragment announcing a deprecation without adding the key
// to the code is caught by the runtime-signal rule, not here.
func TestVersioningDoc_ListsEveryDeprecatedKeyNamedInUpgradingFragments(t *testing.T) {
	aliases, ignored := deprecatedKeysInCode(t)
	doc := readDoc(t, "docs/VERSIONING.md")
	dir := filepath.Join(repoRoot(t), "docs", "upgrading.d")
	files, err := filepath.Glob(filepath.Join(dir, "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if filepath.Base(f) == "README.md" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		text := string(b)
		for _, k := range append(append([]string{}, aliases...), ignored...) {
			if strings.Contains(text, "`"+k+"`") && !hasTableRow(doc, k) {
				t.Errorf("%s names deprecated key %q but docs/VERSIONING.md section 4 has no row for it", filepath.Base(f), k)
			}
		}
	}
}
