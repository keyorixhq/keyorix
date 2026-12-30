package docsdrift

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestFoldFragmentsRepointsChangelogCitations: scripts/docs/fold-fragments.sh deletes a
// folded docs/*.d/ note, so a changelog.d/ fragment that cites the note by its path
// would be left citing a deleted file (the DOCS-DEADLINK-1 leftover). The fold must
// repoint the citation to the flat file's section anchor, and that anchor must be a
// heading of the flat file after the fold.
//
// It runs the real script on a throw-away copy of the inputs (the FOLD_* variables the
// script's own self-test uses); it does not read or change the repository's docs.
// It does not prove the anchor of a heading that repeats in the flat file (GitHub adds
// "-1"): the script says so in its header.
func TestFoldFragmentsRepointsChangelogCitations(t *testing.T) {
	root := repoRoot(t)
	script := filepath.Join(root, "scripts", "docs", "fold-fragments.sh")
	dir := t.TempDir()
	write := func(rel, body string) string {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfgDoc := write("CONFIGURATION.md", "# Cfg\n\n## server\n\nServer text.\n\n### Limits (`server.limits`)\n\nExisting.\n\n## storage\n\nStorage text.\n")
	upDoc := write("UPGRADING.md", "# Up\n\n## 6z. Z\n\nz\n\n## 7. Rollback\n\nr\n")
	cfgFrag := write("configuration.d/server__limits__max_body.md", "### `server.limits.max_body`\n\nMax body.\n")
	cfgNoHeading := write("configuration.d/storage__sync.md", "Body with no heading of its own.\n")
	upFrag := write("upgrading.d/refuse-thing.md", "## Thing is refused\n\nDo the other thing.\n")
	write("configuration.d/README.md", "readme\n")

	cited := write("changelog.d/1-cites.md", "### Changed\n- A (`"+upFrag+"`), key `"+cfgFrag+"`, and again `"+upFrag+"`.\n")
	citedNoHeading := write("changelog.d/2-cites-headingless.md", "### Fixed\n- See "+cfgNoHeading+".\n")
	untouched := "### Changed\n- Mentions `" + strings.TrimSuffix(upFrag, ".md") + "-other.md` and `docs/upgrading.d/not-folded.md`.\n"
	other := write("changelog.d/3-other.md", untouched)

	cmd := exec.Command("bash", script)
	cmd.Env = append(os.Environ(),
		"FOLD_CONFIG_DOC="+cfgDoc, "FOLD_UPGRADING_DOC="+upDoc,
		"FOLD_CONFIG_DIR="+filepath.Join(dir, "configuration.d"),
		"FOLD_UPGRADING_DIR="+filepath.Join(dir, "upgrading.d"),
		"FOLD_MAP="+filepath.Join(dir, "no-map"),
		"FOLD_CHANGELOG_DIR="+filepath.Join(dir, "changelog.d"),
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("fold failed: %v\n%s", err, out)
	}
	for _, gone := range []string{cfgFrag, cfgNoHeading, upFrag} {
		if _, err := os.Stat(gone); err == nil {
			t.Fatalf("%s was not deleted by the fold", gone)
		}
	}

	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	got := read(cited)
	want := "### Changed\n- A (`" + upDoc + "#6za-thing-is-refused`), key `" + cfgDoc + "#serverlimitsmax_body`, and again `" + upDoc + "#6za-thing-is-refused`.\n"
	if got != want {
		t.Errorf("citation not repointed to the folded section\n got: %q\nwant: %q", got, want)
	}
	if got, want := read(citedNoHeading), "### Fixed\n- See "+cfgDoc+"#storage.\n"; got != want {
		t.Errorf("a fragment with no heading of its own must be cited by the section it joined\n got: %q\nwant: %q", got, want)
	}
	if got := read(other); got != untouched {
		t.Errorf("a changelog fragment that cites no folded note was changed: %q", got)
	}

	// Every repointed citation names an anchor that exists in the flat file.
	slug := func(h string) string {
		h = strings.ToLower(strings.TrimLeft(h, "# "))
		h = regexp.MustCompile(`[^a-z0-9 _-]`).ReplaceAllString(h, "")
		return strings.ReplaceAll(h, " ", "-")
	}
	anchors := map[string]map[string]bool{}
	for _, doc := range []string{cfgDoc, upDoc} {
		anchors[doc] = map[string]bool{}
		for line := range strings.SplitSeq(read(doc), "\n") {
			if strings.HasPrefix(line, "#") {
				anchors[doc][slug(line)] = true
			}
		}
	}
	for _, p := range []string{cited, citedNoHeading} {
		for doc, set := range anchors {
			for _, m := range regexp.MustCompile(regexp.QuoteMeta(doc)+`#([a-z0-9_-]+)`).FindAllStringSubmatch(read(p), -1) {
				if !set[m[1]] {
					t.Errorf("%s cites %s#%s, which is not a heading of the folded file", filepath.Base(p), filepath.Base(doc), m[1])
				}
			}
		}
	}
}
