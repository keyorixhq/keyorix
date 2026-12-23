package docsdrift

// stale_constants_test.go -- STALE-VALUES-1. A hand-copied constant goes stale
// the day its source changes: PR #5466 raised the growth ceilings 260/44 to
// 285/58 in scripts/ci/check-growth-guards.sh while INV-CORE-package-file-ceiling
// and docs/ARCHITECTURE.md still stated the old values, and only a reviewer saw
// it. For every constant below the single source is a shell variable default;
// each registered copy is a prose or table spot that states the same number, and
// this guard reads both and fails when they differ.
//
// # What it checks
//
//   - the number captured by the source pattern (exactly one match);
//   - every copy: the capture group of its pattern, in EVERY match ("every") or
//     only in the LAST match ("last", for a dated table whose newest row is the
//     current value). A copy whose pattern no longer matches fails too: a reworded
//     sentence must be re-registered, not silently dropped.
//
// # What it does not check
//
//   - copies nobody registered. The census that found these (dup-census) is a
//     heuristic; a new duplicate is better removed (say "see the script", as
//     docs/ARCHITECTURE.md and the invariant do) than registered;
//   - dated history ("ceiling 260 on 2026-10-27", the replay "N=50 flags 16"):
//     those state what was measured then, not the current value;
//   - the meaning of a sentence: only the number inside the registered pattern.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// staleCopy is one place that restates a constant.
type staleCopy struct {
	file    string
	pattern *regexp.Regexp // exactly one capture group: the number
	last    bool           // only the last match must agree (dated tables)
}

// staleConstant is one single-source constant and its registered copies.
type staleConstant struct {
	name   string
	source string
	read   *regexp.Regexp // exactly one capture group: the number
	copies []staleCopy
}

func rx(s string) *regexp.Regexp { return regexp.MustCompile(s) }

var (
	growthScript = "scripts/ci/check-growth-guards.sh"
	ledgerScript = "scripts/ci/check-no-new-ledger.sh"
	ciReadme     = "scripts/ci/README.md"
	growthDoc    = "docs/design/architecture-growth-baseline.md"
)

var staleConstants = []staleConstant{
	{
		name:   "GROWTH_MAX_FILES",
		source: growthScript,
		read:   rx(`MAX_FILES="\$\{GROWTH_MAX_FILES:-(\d+)\}"`),
		copies: []staleCopy{
			{file: growthScript, pattern: rx(`ceiling (\d+) = \d+ files`)},
			{file: ciReadme, pattern: rx("more than (\\d+) non-test `\\.go` files")},
			{file: growthDoc, pattern: rx("\\| files per package \\| \\d+ \\| `[^`]+` \\| (\\d+) \\|"), last: true},
		},
	},
	{
		name:   "GROWTH_MAX_DEPENDENTS",
		source: growthScript,
		read:   rx(`MAX_DEPENDENTS="\$\{GROWTH_MAX_DEPENDENTS:-(\d+)\}"`),
		copies: []staleCopy{
			{file: growthScript, pattern: rx(`ceiling (\d+) = \d+ dependents`)},
			{file: ciReadme, pattern: rx(`more than (\d+) transitive dependents`)},
			{file: growthDoc, pattern: rx("\\| dependents per package \\| \\d+ \\| `[^`]+` \\| (\\d+) \\|"), last: true},
		},
	},
	{
		name:   "LEDGER_MAX_APPEND",
		source: ledgerScript,
		read:   rx(`MAX="\$\{LEDGER_MAX_APPEND:-(\d+)\}"`),
		copies: []staleCopy{
			{file: ledgerScript, pattern: rx(`LEDGER_MAX_APPEND=(\d+) default`)},
			{file: ledgerScript, pattern: rx(`LEDGER_MAX_APPEND \(default (\d+)\)`)},
			{file: ciReadme, pattern: rx(`more than (\d+) lines with none removed`)},
			{file: growthDoc, pattern: rx(`more\s+than\s+(\d+) lines and removes none`)},
		},
	},
	{
		name:   "TRIM_DISK_THRESHOLD_PCT",
		source: "scripts/mutation-testing/trim-gocache.sh",
		read:   rx(`: "\$\{TRIM_DISK_THRESHOLD_PCT:=(\d+)\}"`),
		copies: []staleCopy{
			{file: "scripts/mutation-testing/README.md", pattern: rx("`TRIM_DISK_THRESHOLD_PCT` \\(default (\\d+)%\\)")},
		},
	},
	{
		name:   "OHN_MAX_TEMP_C",
		source: "scripts/fuzzing/oracle-health/nightly/oracle-health-nightly.sh",
		read:   rx(`: "\$\{OHN_MAX_TEMP_C:=(\d+)\}"`),
		copies: []staleCopy{
			{file: "docs/fuzzing/oracle-health-nightly.md", pattern: rx(`temp_avg >= (\d+) C`)},
			{file: "docs/fuzzing/oracle-health-nightly.md", pattern: rx(`\((\d+) C, load5`)},
		},
	},
	{
		// The window must exceed the hourly schedule, so two runs overlap; the
		// workflow comment and the script comment both restate the default.
		name:   "LOOKBACK_MINUTES",
		source: "scripts/detect-mis-based-merges.sh",
		read:   rx(`LOOKBACK_MINUTES="\$\{LOOKBACK_MINUTES:-(\d+)\}"`),
		copies: []staleCopy{
			{file: "scripts/detect-mis-based-merges.sh", pattern: rx(`(\d+) minutes against a \d+-minute schedule`)},
			{file: ".github/workflows/mis-based-merge-detector.yml", pattern: rx(`LOOKBACK_MINUTES=(\d+) for why`)},
		},
	},
	{
		// The admin-bootstrap password length floor. The chart's own `fail` check is
		// also rendered against the source by
		// internal/core/rules/password_policy_helm_chart_test.go (needs helm); this
		// entry covers the prose and the template text without helm. Not registered,
		// on purpose: docs/UPGRADING.md and deploy/testdata/helm-values-0.95.3.yaml
		// state what an older release did.
		name:   "admin password MinLength",
		source: "internal/core/rules/password_policy.go",
		read:   rx(`\bMinLength:\s+(\d+),`),
		copies: []staleCopy{
			{file: "deploy/helm/keyorix/templates/secret.yaml", pattern: rx(`\(len \(toString \.Values\.auth\.adminPassword\)\) (\d+)\)`)},
			{file: "deploy/helm/keyorix/templates/secret.yaml", pattern: rx(`auth\.adminPassword must be at least (\d+) characters`)},
			{file: "deploy/helm/keyorix/values.yaml", pattern: rx(`password policy: at least (\d+) characters`)},
			{file: "deploy/helm/keyorix/values.yaml", pattern: rx(`fails the render if it's under (\d+) characters`)},
			{file: "deploy/helm/keyorix/README.md", pattern: rx(`\*\*at least (\d+) characters, with an uppercase`)},
			{file: "deploy/helm/keyorix/README.md", pattern: rx(`under (\d+) characters, lacks an uppercase`)},
			{file: "deploy/helm/keyorix/README.md", pattern: rx(`≥(\d+) chars, upper\+lower`)},
			{file: "QUICK_START.md", pattern: rx(`meets the policy: at least (\d+) characters with an`)},
			{file: "QUICK_START.md", pattern: rx(`password must be at\s+least (\d+) characters, contain a special`)},
			{file: "docs/operator/j8-kubernetes.md", pattern: rx(`bootstrap policy: at\s+least (\d+) characters, with upper`)},
			{file: "docs/operator/j8-kubernetes.md", pattern: rx(`It must be at least\s+(\d+) characters with an uppercase`)},
			{file: "docs/compliance/SECURITY-FAQ.md", pattern: rx(`\((\d+)-char minimum`)},
		},
	},
}

// numbersIn returns the capture group of every match of re in text.
func numbersIn(re *regexp.Regexp, text string) []string {
	var out []string
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		out = append(out, m[1])
	}
	return out
}

// staleCopyFindings judges one copy against the source value. Pure over strings
// so the calibration test can feed it the real old wording.
func staleCopyFindings(name, want, file string, c staleCopy, text string) []string {
	got := numbersIn(c.pattern, text)
	if len(got) == 0 {
		return []string{fmt.Sprintf("%s: no match for %q: the sentence that restated %s was reworded or removed; "+
			"re-register it in staleConstants (internal/docsdrift/stale_constants_test.go) or drop the copy", file, c.pattern, name)}
	}
	if c.last {
		got = got[len(got)-1:]
	}
	var out []string
	for _, g := range got {
		if g != want {
			out = append(out, fmt.Sprintf("%s: states %s as %s but the source says %s: update the copy (or replace it with a pointer to the source)",
				file, name, g, want))
		}
	}
	return out
}

// staleConstantFindings reads the source and every copy under root.
func staleConstantFindings(t testing.TB, root string, consts []staleConstant) []string {
	t.Helper()
	read := func(rel string) string {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) // #nosec G304 -- registry path under the repo root
		if err != nil {
			t.Fatalf("stale constants: %v", err)
		}
		return string(b)
	}
	var out []string
	for _, c := range consts {
		vals := numbersIn(c.read, read(c.source))
		if len(vals) != 1 {
			out = append(out, fmt.Sprintf("%s: source pattern %q matched %d times in %s, want exactly 1", c.name, c.read, len(vals), c.source))
			continue
		}
		for _, cp := range c.copies {
			out = append(out, staleCopyFindings(c.name, vals[0], cp.file, cp, read(cp.file))...)
		}
	}
	return out
}

func TestStaleConstantCopiesMatchTheirSource(t *testing.T) {
	g := guardrules.Rollout(t)
	root := repoRoot(t)
	copies := 0
	for _, c := range staleConstants {
		copies += len(c.copies)
	}
	if copies < 10 {
		t.Fatalf("only %d registered copies; the registry was emptied or truncated", copies)
	}
	for _, f := range staleConstantFindings(t, root, staleConstants) {
		g.Error(f)
	}
}

// TestStaleConstantCopies_Calibration is the red/green proof. The red cases are
// the real wording PR #5466 left behind (ceilings 260/44 after the raise to
// 285/58) and the registered patterns run against today's real files.
func TestStaleConstantCopies_Calibration(t *testing.T) {
	filesCopy := staleConstants[0].copies

	t.Run("real stale wording is red, current wording is green", func(t *testing.T) {
		stale := "- files per package | 226 | `internal/core` | 260 | 34 files (1.15x) |\n"
		cur := "| files per package | 277 | `internal/core` | 285 | 8 files (2.9%) |\n"
		tableCopy := filesCopy[2]
		if got := staleCopyFindings("GROWTH_MAX_FILES", "285", growthDoc, tableCopy, "| "+strings.TrimPrefix(stale, "- ")); len(got) != 1 {
			t.Errorf("a lone table row stating 260 against source 285 must be red, got %v", got)
		}
		both := "| files per package | 226 | `internal/core` | 260 | 34 files (1.15x) |\n\n" + cur
		if got := staleCopyFindings("GROWTH_MAX_FILES", "285", growthDoc, tableCopy, both); len(got) != 0 {
			t.Errorf("dated history above the current row must be ignored in last mode, got %v", got)
		}
		if got := staleCopyFindings("GROWTH_MAX_FILES", "285", ciReadme, filesCopy[1], "has more than 260 non-test `.go` files or"); len(got) != 1 {
			t.Errorf("README prose with the old ceiling must be red, got %v", got)
		}
		if got := staleCopyFindings("GROWTH_MAX_FILES", "285", ciReadme, filesCopy[1], "has more than 285 non-test `.go` files or"); len(got) != 0 {
			t.Errorf("README prose with the current ceiling must be green, got %v", got)
		}
	})

	t.Run("a reworded sentence is red, not silently dropped", func(t *testing.T) {
		if got := staleCopyFindings("GROWTH_MAX_FILES", "285", ciReadme, filesCopy[1], "has too many files"); len(got) != 1 {
			t.Errorf("a pattern that no longer matches must be reported, got %v", got)
		}
	})

	t.Run("every mode checks all matches", func(t *testing.T) {
		text := "ceiling 285 = 8 files (2.9%)\nand elsewhere ceiling 260 = 34 files\n"
		if got := staleCopyFindings("GROWTH_MAX_FILES", "285", growthScript, filesCopy[0], text); len(got) != 1 {
			t.Errorf("one stale match among several must be red, got %v", got)
		}
	})

	t.Run("a wrapped sentence still matches", func(t *testing.T) {
		wrapped := "warns (never fails) when a PR gains more\nthan 50 lines and removes none in an existing"
		cp := staleConstants[2].copies[3]
		if got := staleCopyFindings("LEDGER_MAX_APPEND", "50", growthDoc, cp, wrapped); len(got) != 0 {
			t.Errorf("line-wrapped copy with the right number must be green, got %v", got)
		}
		if got := staleCopyFindings("LEDGER_MAX_APPEND", "100", growthDoc, cp, wrapped); len(got) != 1 {
			t.Errorf("line-wrapped copy with a stale number must be red, got %v", got)
		}
	})

	t.Run("source pattern must match exactly once", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "src.sh"), []byte("A=1\nA=2\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got := staleConstantFindings(t, dir, []staleConstant{{name: "A", source: "src.sh", read: rx(`A=(\d+)`)}})
		if len(got) != 1 {
			t.Errorf("two source matches must be reported, got %v", got)
		}
	})

	t.Run("mutant: a bumped source turns every real copy red", func(t *testing.T) {
		root := repoRoot(t)
		for _, c := range staleConstants {
			b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(c.source))) // #nosec G304 -- registry path
			if err != nil {
				t.Fatal(err)
			}
			cur := numbersIn(c.read, string(b))
			if len(cur) != 1 {
				t.Fatalf("%s: source pattern matched %d times", c.name, len(cur))
			}
			for _, cp := range c.copies {
				tb, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(cp.file))) // #nosec G304 -- registry path
				if err != nil {
					t.Fatal(err)
				}
				if got := staleCopyFindings(c.name, cur[0]+"0", cp.file, cp, string(tb)); len(got) == 0 {
					t.Errorf("%s copy in %s stayed green after the source value changed: the pattern does not bind to the real text", c.name, cp.file)
				}
			}
		}
	})

	t.Run("mutant: a drifted copy turns red and names its file", func(t *testing.T) {
		root := repoRoot(t)
		for _, c := range staleConstants {
			sb, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(c.source))) // #nosec G304 -- registry path
			if err != nil {
				t.Fatal(err)
			}
			cur := numbersIn(c.read, string(sb))
			if len(cur) != 1 {
				t.Fatalf("%s: source pattern matched %d times", c.name, len(cur))
			}
			for _, cp := range c.copies {
				tb, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(cp.file))) // #nosec G304 -- registry path
				if err != nil {
					t.Fatal(err)
				}
				text := string(tb)
				locs := cp.pattern.FindAllStringSubmatchIndex(text, -1)
				if len(locs) == 0 {
					t.Fatalf("%s copy in %s: pattern matches nothing in the real file", c.name, cp.file)
				}
				// Change the number of the last match only: one drifted spot among
				// the right ones is exactly the case a reviewer misses.
				g := locs[len(locs)-1]
				drifted := text[:g[2]] + cur[0] + "0" + text[g[3]:]
				got := staleCopyFindings(c.name, cur[0], cp.file, cp, drifted)
				if len(got) == 0 {
					t.Errorf("%s copy in %s stayed green after its number drifted", c.name, cp.file)
				}
				for _, f := range got {
					if !strings.Contains(f, cp.file) {
						t.Errorf("%s: a finding for a drifted copy must name its file %s, got %q", c.name, cp.file, f)
					}
				}
			}
		}
	})
}
