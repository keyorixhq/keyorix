package docsdrift

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// DOCS-COMMENT-REFS-1: TestDocsCitedRepoPathsExist reads docs/ only. Go and shell
// comments kept citing docs/upgrading.d/<note>.md for notes that docs/UPGRADING.md had
// folded in and the fold deleted (REVIEW-6205-DEEP-1 found four), so an operator or
// auditor following the comment landed on nothing.
//
// What it reads: the comments of every *.go and *.sh file in the tree (Go: from `//` to
// the end of the line; shell: from a `#` that starts the line or follows whitespace).
// Each docs markdown path in a comment is normalised exactly as the docs test does
// (normalizePathRef) and must exist (pathExists). Exceptions use the row format of
// TestDocsCitedRepoPathsExist but live one per file in
// testdata/comment_doc_refs_exceptions.d/ (see its README): the docs test calls a row no
// document cites stale, which every code-only row would be. A row no comment needs is an
// error here too.
// Words holding `NNN` or `...` are placeholders (adr-NNN-*, adr-101-...floor) and skipped.
//
// What it does NOT read: string literals (an error message that names a note is not a
// comment), `/* */` blocks, vendored or generated trees (node_modules, testdata, .git,
// .scratch, tmp, web/dist), and any claim about what the cited file contains.
//
// Report-only on the first day (docs/guard-rollout.d/TestCommentCitedDocsExist.tsv).

const commentDocExceptions = "testdata/comment_doc_refs_exceptions.d"

// loadCommentDocExceptions reads one `path<TAB>reason` row per file in dir. The file name
// is the path with `/` as `__` and `*` as `STAR` plus `.tsv`, so a name that does not
// match its row is rejected and no two exceptions share a file.
func loadCommentDocExceptions(t testing.TB, dir string) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	out := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".tsv") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name())) //nolint:gosec // fixed testdata dir
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		row := strings.TrimRight(string(b), "\n")
		f := strings.Split(row, "\t")
		if len(f) != 2 || strings.TrimSpace(f[0]) == "" || strings.TrimSpace(f[1]) == "" {
			t.Fatalf("%s/%s: want one path<TAB>reason row with a non-empty reason, got %q", dir, e.Name(), row)
		}
		if want := strings.NewReplacer("/", "__", "*", "STAR").Replace(f[0]) + ".tsv"; e.Name() != want {
			t.Fatalf("%s/%s: file name must match its path, want %s", dir, e.Name(), want)
		}
		out[f[0]] = false // flips to true when a comment needs it
	}
	return out
}

// commentDocRe is a docs/ markdown path as written in a comment.
var commentDocRe = regexp.MustCompile(`docs/[A-Za-z0-9_./<>{}*,-]*\.md`)

// commentDocSkipDirs are directory names the scan does not enter.
var commentDocSkipDirs = map[string]bool{
	".git": true, "node_modules": true, "testdata": true, ".scratch": true, "tmp": true, "dist": true,
}

// commentText returns the comment part of one source line, or "" when it has none. kind
// is the file extension (".go" or ".sh"). A `//` or `#` inside a string literal is not
// told apart from a comment: the scan only looks for docs paths in the remainder, and
// a path-shaped word after such a marker is worth checking either way.
func commentText(kind, line string) string {
	switch kind {
	case ".go":
		for i := 0; i+1 < len(line); i++ {
			if line[i] == '/' && line[i+1] == '/' && (i == 0 || line[i-1] != ':') { // not a URL scheme
				return line[i+2:]
			}
		}
	case ".sh":
		for i := 0; i < len(line); i++ {
			if line[i] == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
				return line[i+1:]
			}
		}
	}
	return ""
}

// commentDocRef is one docs path cited in a comment.
type commentDocRef struct {
	Line int
	Raw  string
	Path string
}

// commentDocRefsIn returns the docs/*.md paths cited in the comments of one source file.
func commentDocRefsIn(kind, src string) []commentDocRef {
	var out []commentDocRef
	for n, line := range strings.Split(src, "\n") {
		c := commentText(kind, line)
		if c == "" {
			continue
		}
		for _, m := range commentDocRe.FindAllString(c, -1) {
			if strings.Contains(m, "NNN") || strings.Contains(m, "...") {
				continue
			}
			if p := normalizePathRef(m); p != "" {
				out = append(out, commentDocRef{Line: n + 1, Raw: m, Path: p})
			}
		}
	}
	return out
}

// commentDocFiles returns the repo-relative *.go and *.sh files to scan, sorted.
func commentDocFiles(t testing.TB, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && commentDocSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if ext := filepath.Ext(p); ext == ".go" || ext == ".sh" {
			rel, _ := filepath.Rel(root, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	sort.Strings(out)
	return out
}

func TestCommentCitedDocsExist(t *testing.T) {
	g := guardrules.Rollout(t)
	root := repoRoot(t)
	files := commentDocFiles(t, root)
	if len(files) < 500 {
		g.Fatalf("only %d .go/.sh files found to scan: the scan root moved", len(files))
	}
	exempt := loadCommentDocExceptions(t, commentDocExceptions)

	checked := 0
	for _, rel := range files {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) //nolint:gosec // repo-relative source path
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		for _, ref := range commentDocRefsIn(filepath.Ext(rel), string(b)) {
			checked++
			if pathExists(root, ref.Path) {
				continue
			}
			if _, ok := exempt[ref.Path]; ok {
				exempt[ref.Path] = true
				continue
			}
			g.Errorf("%s:%d cites `%s` in a comment, which does not exist: name the docs/UPGRADING.md section or the current file, or add a reasoned row to internal/docsdrift/%s", rel, ref.Line, ref.Raw, commentDocExceptions)
		}
	}
	for p, used := range exempt {
		if !used {
			g.Errorf("%s: exception %q is not cited by any scanned comment, or the path exists now: remove it", commentDocExceptions, p)
		}
	}
	g.Logf("%d source files scanned, %d docs path references in comments checked", len(files), checked)
}

func TestCommentCitedDocsExtraction(t *testing.T) {
	// "@@" stands for the comment marker, so this file's own source holds no comment
	// that cites a path (the guard scans this file too).
	goSrc := strings.ReplaceAll("package x\n"+
		"@@ see docs/upgrading.d/gone.md and docs/UPGRADING.md; docs/adr-NNN-x.md and docs/a-...b.md are placeholders.\n"+
		"var s = \"docs/in/string.md\" @@ trailing docs/a/b.md, then docs/upgrading.d/<slug>.md\n"+
		"var u = \"https:@@example.com/docs/url.md\"\n", "@@", "//")
	var got []string
	for _, r := range commentDocRefsIn(".go", goSrc) {
		got = append(got, r.Path)
	}
	want := []string{"docs/upgrading.d/gone.md", "docs/UPGRADING.md", "docs/a/b.md", "docs/upgrading.d/<slug>.md"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("go: extracted\n  %q\nwant\n  %q", got, want)
	}

	shSrc := "#!/bin/sh\necho docs/not/comment.md\nstep x # (docs/upgrading.d/gone.md)\n# docs/UPGRADING.md\nurl=a#docs/no/space.md\n"
	got = nil
	for _, r := range commentDocRefsIn(".sh", shSrc) {
		got = append(got, r.Path)
	}
	want = []string{"docs/upgrading.d/gone.md", "docs/UPGRADING.md"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("sh: extracted\n  %q\nwant\n  %q", got, want)
	}

	root := t.TempDir()
	for _, f := range []string{"docs/UPGRADING.md", "docs/upgrading.d/kept.md"} {
		p := filepath.Join(root, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for p, want := range map[string]bool{
		"docs/UPGRADING.md": true, "docs/upgrading.d/kept.md": true,
		"docs/upgrading.d/gone.md": false, "docs/upgrading.d/<slug>.md": true,
	} {
		if got := pathExists(root, p); got != want {
			t.Errorf("pathExists(%q) = %v, want %v", p, got, want)
		}
	}
}
