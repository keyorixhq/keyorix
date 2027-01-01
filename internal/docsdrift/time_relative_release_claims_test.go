package docsdrift

// time_relative_release_claims_test.go -- PILOT-DOCS-CLAIMS-1. A customer reads
// the docs on the day a release is cut. "On v0.97.0 (the current `latest`
// release)", "the newest tag, v0.97.0" and "on `main` and in no release yet" are
// true until the next release is published and silently wrong after it
// (REVIEW-6443-DEEP-1 found getting-started.md saying so). The fix is the
// version-conditional form: "v0.97.0 and earlier", "not in v0.97.0 or earlier",
// "releases after v0.97.0". This guard fails when a Markdown paragraph under
// docs/ or README.md uses one of the phrasings the inventory found.
//
// # What it recognises (regexes in timeRelativeClaims, one per shape found)
//
//   - "current `latest` release";
//   - "newest / latest / most recent / current [release|tag|version][,|:|is] vX.Y.Z"
//     ("the newest tag, v0.97.0", "(latest: v0.97.0)");
//   - "vX.Y.Z (the current|latest|newest ...)" and "vX.Y.Z today";
//   - "in no release yet", "no release yet", "not tagged yet", "not yet released";
//   - "no published release", "published releases embed no", "a published
//     release, which embeds no", "no release after vX".
//
// A "> " blockquote marker in the middle of a wrapped phrase is removed first.
//
// The unit is one paragraph, list item or table row outside fenced code, so a
// phrase wrapped over two source lines is still seen.
//
// # What it does not recognise
//
//   - A paraphrase with no listed phrase ("the release we shipped last month",
//     "the only tag so far"), and a bare "the newest tag" with no version after
//     it: "Use the newest tag from the releases page" is an instruction that stays
//     true, so it is not a finding.
//   - Anything outside docs/**/*.md and README.md: code comments, string
//     literals, .txt transcripts, the separate cli/ and operator/ modules.
//   - Whether a version-conditional rewrite is itself true ("v0.97.0 and earlier
//     embed no key"); a person checks that against the release.
//   - The exemptions below, each with its reason.

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

type timeRelativeClaim struct {
	name string
	re   *regexp.Regexp
}

var timeRelativeClaims = []timeRelativeClaim{
	{"current-latest-release", regexp.MustCompile(`(?i)\bcurrent\W{1,3}latest\W{1,3}release\b`)},
	{"newest-is-version", regexp.MustCompile(`(?i)\b(?:newest|latest|most recent|current)\b(?: (?:published|tagged|final))?(?: (?:release|tag|version))?(?:,| is| was|:)? \(?v\d+\.\d+\.\d+`)},
	{"version-parenthetical", regexp.MustCompile(`(?i)\bv\d+\.\d+\.\d+ \((?:the )?(?:current|latest|newest)\b`)},
	{"version-today", regexp.MustCompile(`(?i)\bv\d+\.\d+\.\d+ today\b`)},
	{"no-release-yet", regexp.MustCompile(`(?i)\b(?:in no|in a|no|any) (?:published )?release yet\b|\bnot tagged yet\b|\bnot yet (?:tagged|released|published)\b`)},
	{"no-published-release", regexp.MustCompile(`(?i)\bno published release\b|\bpublished releases embed no\b|\b(?:a|any) published release,? which embeds no\b|\bno release after v\d`)},
}

var blockquoteMarker = regexp.MustCompile(`(?:^|\s)>+(?:\s|$)`)

// timeRelativeExemptions are repo-relative files the guard skips, each with the
// reason and what removes the exemption.
var timeRelativeExemptions = map[string]string{
	// #6460 owns this page (release-verification tails); the sentence at
	// "no published release carries the bundle so far" is its to reword.
	// Remove when #6460 has merged and the sentence is version-conditional.
	"docs/operator/verifying-releases.md": "owned by #6460; reworded there",
	// A flat file that only docs/fold-* PRs edit (CLAUDE.md, "Docs"). Its upgrade
	// notes are dated records of the release they were written for.
	"docs/UPGRADING.md": "flat file edited only by fold PRs; dated upgrade notes",
	// A narrative of a past review decision ("since this hasn't shipped in a
	// release yet, a free fix"): a dated record, not a claim about the current
	// release. Remove if the page is retired.
	"docs/migrate/VAULT-HEALTH-SCAN.md": "dated narrative of a past review decision",
	// A research spike about a third-party project ("latest release v7.14.3" is
	// Keylime's version, not a Keyorix release) written on a fixed date.
	"docs/design-rd-keylime-spike.md": "third-party version in a dated research spike",
}

// timeRelativeFindings returns one message per unit that uses a time-relative
// release phrasing.
func timeRelativeFindings(rel string, units []wordingUnit) []string {
	var out []string
	for _, u := range units {
		// A phrase wrapped inside a blockquote carries a "> " marker in the middle
		// ("The newest > tag, v0.97.0"); take the markers out before matching.
		text := blockquoteMarker.ReplaceAllString(u.text, " ")
		for _, c := range timeRelativeClaims {
			if m := c.re.FindString(text); m != "" {
				out = append(out, fmt.Sprintf("%s:%d: %q is time-relative (%s): it is false once the next release is published; "+
					"say \"v0.97.0 and earlier\", \"not in v0.97.0 or earlier\" or \"releases after v0.97.0\"", rel, u.line, m, c.name))
			}
		}
	}
	return out
}

// scanTimeRelativeClaims walks docs/ and README.md and returns every finding.
func scanTimeRelativeClaims(t testing.TB, root string) (findings []string, scanned int) {
	t.Helper()
	scanFile := func(rel string) {
		if _, skip := timeRelativeExemptions[rel]; skip {
			return
		}
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) // #nosec G304 -- walked path under the repo root
		if err != nil {
			t.Fatal(err)
		}
		scanned++
		findings = append(findings, timeRelativeFindings(rel, markdownUnits(string(b)))...)
	}
	scanFile("README.md")
	err := filepath.WalkDir(filepath.Join(root, "docs"), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "testdata" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".md") {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		scanFile(filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return findings, scanned
}

func TestDocsNoTimeRelativeReleaseClaims(t *testing.T) {
	g := guardrules.Rollout(t)
	findings, scanned := scanTimeRelativeClaims(t, repoRoot(t))
	if scanned < 200 {
		t.Fatalf("scanned only %d Markdown files; the walk broke silently", scanned)
	}
	sort.Strings(findings)
	for _, f := range findings {
		g.Error(f)
	}
}

// TestTimeRelativeReleaseClaimsExemptionsExist keeps the exemption list from
// outliving its file.
func TestTimeRelativeReleaseClaimsExemptionsExist(t *testing.T) {
	root := repoRoot(t)
	for rel, reason := range timeRelativeExemptions {
		if strings.TrimSpace(reason) == "" {
			t.Errorf("exemption %s has no reason", rel)
		}
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
			t.Errorf("exempted file %s no longer exists (%v): remove the exemption", rel, err)
		}
	}
}

// TestTimeRelativeReleaseClaims_Calibration is the guard's red/green proof. The
// red lines are the wording this lane rewrote, verbatim; the green lines are the
// rewrites and the instruction that stays true.
func TestTimeRelativeReleaseClaims_Calibration(t *testing.T) {
	red := []string{
		"On v0.97.0 (the current `latest` release) `admin init` shows no recovery key; you create it",
		"The newest tag, v0.97.0 (2026-11-25), has `docs/operations/`",
		"it exists on `main` and in no release yet (the newest, v0.97.0, does not have it)",
		"**The replica refusal is on `main` and in no\nrelease yet** (v0.97.0 does not have it)",
		"no published release embeds a key (latest: v0.97.0).",
		"the first release with a key is not tagged yet",
		"the last recorded hop (`defaultUpgradeFromReleaseTag`, v0.97.0 today) -> the build at HEAD",
		"step was not run on a published release: no release after v0.97.0 has been published",
		"Caveat (2026-12-02): published releases embed no key, so this does not yet work",
		"**Not usable with a published release yet.** No published release embeds an update-signing key",
		"> `bundle verify` below do not yet work on a\n> published release, which embeds no key: [the caveat](x.md).",
		"> **Check the release first.** This page lives on `main`. The newest\n> tag, v0.97.0 (2026-11-25), has `docs/operations/`",
	}
	green := []string{
		"On v0.97.0 `admin init` shows no recovery key; you create it",
		"That flag does not exist on v0.97.0 and earlier.",
		"it exists on `main`; v0.97.0 and earlier do not have it",
		"**The replica refusal is on `main`, not in v0.97.0 or earlier**",
		"v0.97.0 and earlier embed no key (checked 2026-12-18).",
		"Use the newest tag from the releases page; examples below use `v0.97.0`.",
		"`checksums.txt.sigstore.json` is published by releases after v0.97.0",
		"The tag v0.97.0 (2026-11-25) has `docs/operations/`",
	}
	for _, line := range red {
		units := markdownUnits(line)
		if got := timeRelativeFindings("x.md", units); len(got) == 0 {
			t.Errorf("not caught (want a finding): %q", line)
		}
	}
	for _, line := range green {
		units := markdownUnits(line)
		if got := timeRelativeFindings("x.md", units); len(got) != 0 {
			t.Errorf("false positive on %q: %v", line, got)
		}
	}
}
