package release_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// These tests run scripts/changelog-assemble.sh against a throwaway CHANGELOG.md
// and changelog.d/ (CHANGELOG_FILE / CHANGELOG_DIR), never the real ones.
// Fixtures follow the real layout: "### <Section>" directly followed by bullets.

const assembleScript = "../changelog-assemble.sh"

type assembleRun struct {
	out  string
	code int
}

func runAssemble(t *testing.T, changelog string, fragments map[string]string, args ...string) (assembleRun, string, string) {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "CHANGELOG.md")
	frags := filepath.Join(dir, "changelog.d")
	if err := os.Mkdir(frags, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(changelog), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, body := range fragments {
		if err := os.WriteFile(filepath.Join(frags, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("bash", append([]string{assembleScript}, args...)...) //nolint:gosec // this repo's own script
	cmd.Env = append(os.Environ(), "CHANGELOG_FILE="+file, "CHANGELOG_DIR="+frags)
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	got, rerr := os.ReadFile(file)
	if rerr != nil {
		t.Fatal(rerr)
	}
	left, _ := filepath.Glob(filepath.Join(frags, "*.md"))
	names := make([]string, 0, len(left))
	for _, l := range left {
		names = append(names, filepath.Base(l))
	}
	return assembleRun{out: string(out), code: code}, string(got), strings.Join(names, ",")
}

const releasedTail = `## v0.97.0 — 2026-11-24

### Security
- ancient fix
`

const existing098 = `# Changelog

## v0.98.0 — 2026-12-12

### Security
- old sec 1
- old sec 2

### Fixed
- old fix

### Testing
- old test

` + releasedTail

// TestAssembleMergesIntoExistingVersionSection: fragments that merged after the
// release PR assembled v0.98.0 land inside that one section, bullets after the
// existing ones, missing sections in the fixed order, the heading date kept,
// the older release byte-for-byte unchanged, the fragments deleted.
func TestAssembleMergesIntoExistingVersionSection(t *testing.T) {
	frags := map[string]string{
		"a.md": "### Security\n- new sec A\n\n### Added\n- new add A\n",
		"b.md": "### Security\n- new sec B\n\n### Fixed\n- new fix B\n\n### Internal\n- new int B\n",
	}
	// A date argument is ignored for an existing heading.
	run, got, left := runAssemble(t, existing098, frags, "v0.98.0", "2026-12-20")
	if run.code != 0 {
		t.Fatalf("exit %d: %s", run.code, run.out)
	}
	want := `# Changelog

## v0.98.0 — 2026-12-12

### Security
- old sec 1
- old sec 2
- new sec A
- new sec B

### Added
- new add A

### Fixed
- old fix
- new fix B

### Testing
- old test

### Internal
- new int B

` + releasedTail
	if got != want {
		t.Fatalf("CHANGELOG.md mismatch\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
	if n := strings.Count(got, "\n## v0.98.0 "); n != 1 {
		t.Fatalf("want exactly one v0.98.0 heading, got %d", n)
	}
	if left != "" {
		t.Fatalf("fragments not deleted: %s", left)
	}
}

// TestAssembleMergeKeepsSectionsInsideTheVersion: a section the target lacks is
// inserted inside the target, never into the next (older) release.
func TestAssembleMergeKeepsSectionsInsideTheVersion(t *testing.T) {
	_, got, _ := runAssemble(t, existing098,
		map[string]string{"c.md": "### Documentation\n- new doc\n"}, "0.98.0")
	head, tail, ok := strings.Cut(got, "## v0.97.0")
	if !ok || !strings.Contains(head, "### Documentation\n- new doc\n") || strings.Contains(tail, "new doc") {
		t.Fatalf("Documentation bullet not inside v0.98.0:\n%s", got)
	}
	if strings.Index(head, "### Fixed") > strings.Index(head, "### Documentation") ||
		strings.Index(head, "### Documentation") > strings.Index(head, "### Testing") {
		t.Fatalf("Documentation not between Fixed and Testing:\n%s", head)
	}
}

// TestAssembleNewVersionStillInsertsAboveNewest: the original path (no existing
// heading) is unchanged.
func TestAssembleNewVersionStillInsertsAboveNewest(t *testing.T) {
	run, got, left := runAssemble(t, "# Changelog\n\n"+releasedTail,
		map[string]string{"a.md": "### Fixed\n- f\n\n### Added\n- a\n"}, "v0.98.0", "2026-12-12")
	if run.code != 0 {
		t.Fatalf("exit %d: %s", run.code, run.out)
	}
	want := "# Changelog\n\n## v0.98.0 — 2026-12-12\n\n### Added\n- a\n\n### Fixed\n- f\n\n" + releasedTail
	if got != want {
		t.Fatalf("mismatch\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
	if left != "" {
		t.Fatalf("fragments not deleted: %s", left)
	}
}

// TestAssembleInvalidFragmentChangesNothingOnMerge: validation still runs first.
func TestAssembleInvalidFragmentChangesNothingOnMerge(t *testing.T) {
	run, got, left := runAssemble(t, existing098,
		map[string]string{"bad.md": "### Nonsense\n- x\n"}, "v0.98.0")
	if run.code == 0 {
		t.Fatalf("want failure, got success: %s", run.out)
	}
	if got != existing098 || left != "bad.md" {
		t.Fatalf("changed despite invalid fragment: left=%q", left)
	}
}

// TestAssembleRefusesMergeIntoOlderRelease: a late fragment merges only into the
// NEWEST release heading. Naming an older, already shipped release (a typo during
// the fold) is refused and nothing changes.
func TestAssembleRefusesMergeIntoOlderRelease(t *testing.T) {
	run, got, left := runAssemble(t, existing098,
		map[string]string{"a.md": "### Fixed\n- late\n"}, "v0.97.0")
	if run.code == 0 {
		t.Fatalf("want failure, got success: %s", run.out)
	}
	if got != existing098 || left != "a.md" {
		t.Fatalf("changed despite refusal: left=%q\n%s", left, got)
	}
}

// TestAssembleMergeIgnoresDotsAsWildcards: the heading match is literal, so
// v0.98.0 does not match a "## v0x98y0" heading; it takes the new-version path.
func TestAssembleMergeIgnoresDotsAsWildcards(t *testing.T) {
	in := "# Changelog\n\n## v0x98y0 — 2026-12-12\n\n### Fixed\n- odd\n"
	run, got, left := runAssemble(t, in,
		map[string]string{"a.md": "### Fixed\n- late\n"}, "v0.98.0", "2026-12-20")
	if run.code != 0 || strings.Contains(run.out, "merged the fragments") {
		t.Fatalf("exit %d, must not merge: %s", run.code, run.out)
	}
	if !strings.Contains(got, "## v0.98.0 — 2026-12-20\n\n### Fixed\n- late\n") || left != "" {
		t.Fatalf("bullet not under a new heading: left=%q\n%s", left, got)
	}
}

// TestAssembleMergeIntoLastSectionAfterOtherHeading: a "## " heading before the
// target must not leak the target state into the second awk pass; new sections
// land inside the target, below its heading.
func TestAssembleMergeIntoLastSectionAfterOtherHeading(t *testing.T) {
	in := "# Changelog\n\n## Notes\n\nsome prose\n\n## v0.98.0 — 2026-12-12\n\n### Security\n- old sec\n"
	run, got, left := runAssemble(t, in,
		map[string]string{"a.md": "### Added\n- new add\n"}, "v0.98.0")
	if run.code != 0 {
		t.Fatalf("exit %d: %s", run.code, run.out)
	}
	i, j := strings.Index(got, "## v0.98.0 "), strings.Index(got, "### Added\n- new add")
	if i < 0 || j < i || left != "" {
		t.Fatalf("Added not inside v0.98.0: left=%q\n%s", left, got)
	}
}
