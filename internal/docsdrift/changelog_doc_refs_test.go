package docsdrift

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// DOCS-DEADLINK-1: changelog.d/fips-exit-78-self-test-refusal.md sent an operator to
// the fips-self-test-exit-78 note in the docs/upgrading.d directory, a note that
// docs/UPGRADING.md had folded in and the fold deleted. TestDocsCitedRepoPathsExist reads docs/ and TestCommentCitedDocsExist
// reads Go and shell comments; neither reads the changelog fragments, which are what an
// operator reads first when upgrading.
//
// What it reads: every changelog.d/*.md file, whole (a fragment is prose, so there is no
// comment to isolate). Each docs/ path with a file extension is normalised exactly as the
// docs test does (normalizePathRef) and must exist (pathExists). Words holding `NNN` or
// `...` are placeholders and skipped.
//
// What it does NOT read: CHANGELOG.md (already released text, kept as written), paths
// without an extension (a bare directory), and any claim about what the cited file holds.
//
// Report-only on the first day (docs/guard-rollout.d/TestChangelogCitedDocsExist.tsv).

const changelogFragmentDir = "changelog.d"

// changelogDocRe is a docs/ file path as written in a changelog fragment.
var changelogDocRe = regexp.MustCompile(`docs/[A-Za-z0-9_./<>{}*,-]*\.[A-Za-z0-9]+`)

// changelogDocRefsIn returns the docs/ file paths cited in one fragment.
func changelogDocRefsIn(src string) []commentDocRef {
	var out []commentDocRef
	for n, line := range strings.Split(src, "\n") {
		for _, loc := range changelogDocRe.FindAllStringIndex(line, -1) {
			m := line[loc[0]:loc[1]]
			if strings.Contains(m, "NNN") || strings.Contains(m, "...") {
				continue
			}
			// A docs/ that follows a path or URL character (a web/ prefix, a URL host) is not ours.
			if loc[0] > 0 && strings.ContainsRune("/.-_", rune(line[loc[0]-1])) {
				continue
			}
			if p := normalizePathRef(m); p != "" {
				out = append(out, commentDocRef{Line: n + 1, Raw: m, Path: p})
			}
		}
	}
	return out
}

func TestChangelogCitedDocsExist(t *testing.T) {
	g := guardrules.Rollout(t)
	root := repoRoot(t)
	files, err := filepath.Glob(filepath.Join(root, changelogFragmentDir, "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	if len(files) < 3 {
		g.Fatalf("only %d files in %s: the scan root moved", len(files), changelogFragmentDir)
	}

	checked := 0
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // repo-relative fragment path
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		rel := changelogFragmentDir + "/" + filepath.Base(f)
		for _, ref := range changelogDocRefsIn(string(b)) {
			checked++
			if !pathExists(root, ref.Path) {
				g.Errorf("%s:%d cites `%s`, which does not exist: name the docs/UPGRADING.md section or the current file", rel, ref.Line, ref.Raw)
			}
		}
	}
	g.Logf("%d changelog fragments scanned, %d docs path references checked", len(files), checked)
}

func TestChangelogCitedDocsExtraction(t *testing.T) {
	src := "- see `docs/upgrading.d/gone.md` and docs/UPGRADING.md; docs/adr-NNN-x.md and docs/a-...b.md are placeholders.\n" +
		"- ledger docs/security-closures.d/x.tsv, then docs/operator/ (a directory) and https://example.com/docs/url.md.\n"
	var got []string
	for _, r := range changelogDocRefsIn(src) {
		got = append(got, r.Path)
	}
	want := []string{"docs/upgrading.d/gone.md", "docs/UPGRADING.md", "docs/security-closures.d/x.tsv"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("extracted\n  %q\nwant\n  %q", got, want)
	}
}
