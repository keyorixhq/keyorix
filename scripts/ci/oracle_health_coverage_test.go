package ci_test

// ORH-COVERAGE-1: the oracle-health coverage table says, for every fuzz target
// registered in scripts/fuzzing/targets.d, whether the nightly oracle-health suite
// (scripts/fuzzing/oracle-health/entries.d) plants a defect for it, and if not why.
// The table is derived here, never hand-kept, and never committed: a committed copy
// would go stale whenever any PR adds a fuzz target, and two queued PRs that each
// regenerate it would collide (docs/guard-rollout-contract.md rule 3). Write it to the
// gitignored .scratch/oracle-health-coverage.md with
//
//	ORACLE_HEALTH_COVERAGE_UPDATE=1 go test ./scripts/ci -run TestOracleHealthCoverageDoc
//
// An entry covers a target when the entry's package (MODULE_DIR + PKG) is the target's
// package and the target's name is one of the names in the entry's TARGET (split on
// "|") or RUN (anchors, parentheses and any "/subtest" part removed, split on "|").
// KIND=selftest entries have no package and cover nothing.
//
// The reason for a target without an entry is derived, in this order: the package is a
// third-party conformance suite (not plantable: no Keyorix code in the path); a row in
// scripts/fuzzing/oracle-health/coverage-reasons.d (one file per row, so the list never
// becomes a shared flat file); otherwise "missing". A reason row that names a target
// which now has an entry, or one that is not registered, fails the test (stale row); so
// does a package row ("*") once every registered target in that package has an entry.
//
// Not covered: whether a reason row is true (it is a reviewed statement, cited to the
// skip or harness text it rests on), and dashdiag.d, which belongs to another repository
// and is not run by the nightly.

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

const (
	orhCoverageOut     = "../../.scratch/oracle-health-coverage.md"
	orhCoverageReasons = "oracle-health/coverage-reasons.d"
)

var orhThirdPartyPrefixes = []string{"fuzz/thirdparty/", "internal/libconformance", "internal/wycheproof", "internal/boundedworksweep"}

type orhTarget struct{ pkg, name string }

type orhEntry struct {
	id, desc, blind string
	names           []string
	pkg             string
}

type orhReason struct{ category, text string }

func orhReadKV(t *testing.T, path string) map[string]string {
	t.Helper()
	fh, err := os.Open(path) // #nosec G304 -- registry file under scripts/fuzzing
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer func() { _ = fh.Close() }()
	kv := map[string]string{}
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			kv[k] = v
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return kv
}

func orhTargets(t *testing.T) []orhTarget {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(fuzzingDir, "targets.d", "*.conf"))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[orhTarget]bool{}
	var out []orhTarget
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- registry file under scripts/fuzzing
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		for line := range strings.SplitSeq(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			parts := strings.Split(line, "|")
			if len(parts) < 2 {
				continue
			}
			tg := orhTarget{strings.TrimPrefix(parts[0], "./"), parts[1]}
			if !seen[tg] {
				seen[tg] = true
				out = append(out, tg)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].pkg != out[j].pkg {
			return out[i].pkg < out[j].pkg
		}
		return out[i].name < out[j].name
	})
	return out
}

func orhEntries(t *testing.T) []orhEntry {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(fuzzingDir, "oracle-health", "entries.d", "*.conf"))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	var out []orhEntry
	for _, f := range files {
		kv := orhReadKV(t, f)
		if kv["KIND"] == "selftest" {
			continue
		}
		pkg := strings.TrimPrefix(kv["PKG"], "./")
		if md := kv["MODULE_DIR"]; md != "" && md != "." {
			pkg = md + "/" + pkg
			pkg = strings.TrimSuffix(pkg, "/.")
		}
		run := kv["RUN"]
		run, _, _ = strings.Cut(run, "/")
		run = strings.NewReplacer("^", "", "$", "", "(", "", ")", "").Replace(run)
		var names []string
		for _, s := range []string{run, kv["TARGET"]} {
			for n := range strings.SplitSeq(s, "|") {
				if n = strings.TrimSpace(n); n != "" {
					names = append(names, n)
				}
			}
		}
		out = append(out, orhEntry{
			id: strings.TrimSuffix(filepath.Base(f), ".conf"), desc: kv["DESC"],
			blind: kv["KNOWN_BLIND"], names: names, pkg: pkg,
		})
	}
	return out
}

// orhReasons reads coverage-reasons.d: one `pkg<TAB>target-or-*<TAB>category<TAB>reason` row per file.
func orhReasons(t *testing.T) (rows map[orhTarget]orhReason, problems []string) {
	t.Helper()
	rows = map[orhTarget]orhReason{}
	files, err := filepath.Glob(filepath.Join(fuzzingDir, filepath.FromSlash(orhCoverageReasons), "*.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- registry file under scripts/fuzzing
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		var data []string
		for line := range strings.SplitSeq(string(b), "\n") {
			if line = strings.TrimRight(line, "\r"); line != "" && !strings.HasPrefix(line, "#") {
				data = append(data, line)
			}
		}
		base := filepath.Base(f)
		if len(data) != 1 {
			problems = append(problems, fmt.Sprintf("%s: want exactly one row, found %d", base, len(data)))
			continue
		}
		c := strings.Split(data[0], "\t")
		if len(c) != 4 || c[3] == "" {
			problems = append(problems, fmt.Sprintf("%s: want pkg<TAB>target<TAB>category<TAB>reason", base))
			continue
		}
		switch c[2] {
		case "not-plantable", "heavy", "skipped-by-design":
		default:
			problems = append(problems, fmt.Sprintf("%s: category %q is not not-plantable, heavy or skipped-by-design", base, c[2]))
			continue
		}
		key := orhTarget{c[0], c[1]}
		if _, dup := rows[key]; dup {
			problems = append(problems, fmt.Sprintf("%s: a second row for %s %s", base, c[0], c[1]))
			continue
		}
		rows[key] = orhReason{c[2], c[3]}
	}
	return rows, problems
}

func orhRender(targets []orhTarget, entries []orhEntry, reasons map[orhTarget]orhReason) (doc string, problems []string) {
	covered := map[orhTarget][]string{}
	matched := map[string]bool{}
	for _, e := range entries {
		for _, n := range e.names {
			tg := orhTarget{e.pkg, n}
			for _, reg := range targets {
				if reg == tg {
					id := "`" + e.id + "`"
					if e.blind != "" {
						id += " (KNOWN_BLIND)"
					}
					covered[tg] = append(covered[tg], id)
					matched[e.id] = true
				}
			}
		}
	}
	for k := range covered {
		sort.Strings(covered[k])
		covered[k] = dedupe(covered[k])
	}
	isThird := func(pkg string) bool {
		for _, p := range orhThirdPartyPrefixes {
			if strings.HasPrefix(pkg, p) {
				return true
			}
		}
		return false
	}
	registered := map[orhTarget]bool{}
	pkgs := map[string]bool{}
	uncovered := map[string]bool{}
	for _, tg := range targets {
		registered[tg] = true
		pkgs[tg.pkg] = true
		if len(covered[tg]) == 0 {
			uncovered[tg.pkg] = true
		}
	}
	for key, r := range reasons {
		switch {
		case key.name == "*" && !pkgs[key.pkg]:
			problems = append(problems, fmt.Sprintf("reason row for package %s: no registered target there", key.pkg))
		case key.name == "*" && !uncovered[key.pkg]:
			problems = append(problems, fmt.Sprintf("reason row for package %s (%s): every target there has an entry now, delete the row", key.pkg, r.category))
		case key.name != "*" && !registered[key]:
			problems = append(problems, fmt.Sprintf("reason row for %s %s: not a registered target", key.pkg, key.name))
		case key.name != "*" && len(covered[key]) > 0:
			problems = append(problems, fmt.Sprintf("reason row for %s %s (%s): the target has an entry now, delete the row", key.pkg, key.name, r.category))
		}
	}
	sort.Strings(problems)
	var rows []string
	with, blind := 0, 0
	byWhy := map[string]int{}
	for _, tg := range targets {
		entry, why := "none", ""
		if ids := covered[tg]; len(ids) > 0 {
			entry = strings.Join(ids, ", ")
			with++
			if strings.Contains(entry, "KNOWN_BLIND") {
				blind++
			}
		} else {
			switch r, ok := orhPick(reasons, tg); {
			case ok:
				why = r.category + ": " + r.text
				byWhy[r.category]++
			case isThird(tg.pkg):
				why = "not-plantable: third-party library conformance, no Keyorix product code in the path"
				byWhy["not-plantable"]++
			default:
				why = "missing: no plant written yet"
				byWhy["missing"]++
			}
		}
		rows = append(rows, fmt.Sprintf("| `%s` `%s` | %s | %s |", tg.pkg, tg.name, entry, why))
	}
	var orphans []string
	for _, e := range entries {
		if !matched[e.id] {
			orphans = append(orphans, fmt.Sprintf("- `%s` (`%s`: %s)", e.id, e.pkg, strings.Join(e.names, ", ")))
		}
	}
	var b strings.Builder
	b.WriteString("# Oracle-health coverage per fuzz target\n\n")
	b.WriteString("<!-- GENERATED by scripts/ci/oracle_health_coverage_test.go (TestOracleHealthCoverageDoc); not committed.\n")
	b.WriteString("     Refresh: ORACLE_HEALTH_COVERAGE_UPDATE=1 go test ./scripts/ci -run TestOracleHealthCoverageDoc -->\n\n")
	b.WriteString("Every fuzz target registered in `scripts/fuzzing/targets.d`, with the nightly oracle-health entry\n")
	b.WriteString("(`scripts/fuzzing/oracle-health/entries.d`) that plants a defect for it, or the reason it has none.\n")
	b.WriteString("Reasons: `not-plantable` (no Keyorix code in the path), `heavy` (needs a process, a cluster or PostgreSQL),\n")
	b.WriteString("`skipped-by-design`, `missing` (nothing prevents an entry; none written yet). A `KNOWN_BLIND` entry\n")
	b.WriteString("means the plant is not caught by the harness today. How the reasons are kept: the header of\n")
	b.WriteString("`scripts/ci/oracle_health_coverage_test.go`.\n\n")
	fmt.Fprintf(&b, "Targets: %d. With an entry: %d (of which KNOWN_BLIND: %d). Without: %d (", len(targets), with, blind, len(targets)-with)
	var cats []string
	for c := range byWhy {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	for i, c := range cats {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %d", c, byWhy[c])
	}
	b.WriteString(").\n\n| target | entry | why none |\n|---|---|---|\n")
	b.WriteString(strings.Join(rows, "\n"))
	b.WriteString("\n")
	if len(orphans) > 0 {
		b.WriteString("\n## Entries that name no registered target\n\n")
		b.WriteString("These entries run, but cover no row above (their harness is not in `targets.d`).\n\n")
		b.WriteString(strings.Join(orphans, "\n"))
		b.WriteString("\n")
	}
	return b.String(), problems
}

func orhPick(reasons map[orhTarget]orhReason, tg orhTarget) (orhReason, bool) {
	if r, ok := reasons[tg]; ok {
		return r, true
	}
	r, ok := reasons[orhTarget{tg.pkg, "*"}]
	return r, ok
}

func dedupe(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

// TestOracleHealthCoverageDoc fails when a coverage-reasons.d row is malformed,
// duplicated or stale (see the file header), and with ORACLE_HEALTH_COVERAGE_UPDATE=1
// writes the derived table to .scratch/oracle-health-coverage.md. It does not compare
// against a committed copy: there is none, so an unrelated PR adding a fuzz target
// cannot turn it red. It reads scripts/fuzzing/targets.d, so it is a registry guard
// under docs/guard-rollout-contract.md and goes through guardrules.Rollout.
func TestOracleHealthCoverageDoc(t *testing.T) {
	g := guardrules.Rollout(t)
	reasons, bad := orhReasons(t)
	doc, stale := orhRender(orhTargets(t), orhEntries(t), reasons)
	for _, p := range append(bad, stale...) {
		g.Errorf("%s", p)
	}
	if os.Getenv("ORACLE_HEALTH_COVERAGE_UPDATE") != "1" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(orhCoverageOut), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orhCoverageOut, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s", orhCoverageOut)
}

// TestOracleHealthCoverageRender runs the derivation on a synthetic registry, so the
// guard above is seen to be green on a consistent one and red on each defect it names.
func TestOracleHealthCoverageRender(t *testing.T) {
	targets := []orhTarget{{"internal/a", "FuzzA"}, {"internal/a", "FuzzB"}, {"cli/cmd", "FuzzC"}, {"fuzz/thirdparty/x", "FuzzT"}}
	entries := []orhEntry{
		{id: "a-plant", names: []string{"FuzzA", "FuzzA"}, pkg: "internal/a"},
		{id: "c-blind", names: []string{"FuzzC"}, pkg: "cli/cmd", blind: "x"},
		{id: "elsewhere", names: []string{"FuzzA"}, pkg: "internal/other"},
	}
	reasons := map[orhTarget]orhReason{{"internal/a", "FuzzB"}: {"heavy", "needs PG"}}
	doc, problems := orhRender(targets, entries, reasons)
	if len(problems) != 0 {
		t.Fatalf("consistent registry reported problems: %v", problems)
	}
	for _, want := range []string{
		"| `internal/a` `FuzzA` | `a-plant` |  |",
		"| `internal/a` `FuzzB` | none | heavy: needs PG |",
		"| `cli/cmd` `FuzzC` | `c-blind` (KNOWN_BLIND) |  |",
		"| `fuzz/thirdparty/x` `FuzzT` | none | not-plantable:",
		"Targets: 4. With an entry: 2 (of which KNOWN_BLIND: 1). Without: 2",
		"- `elsewhere` (`internal/other`: FuzzA)",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("rendered doc lacks %q", want)
		}
	}
	reasons[orhTarget{"internal/a", "FuzzA"}] = orhReason{"heavy", "stale"}
	reasons[orhTarget{"internal/a", "FuzzGone"}] = orhReason{"heavy", "unregistered"}
	reasons[orhTarget{"cli/cmd", "*"}] = orhReason{"heavy", "whole package covered"}
	reasons[orhTarget{"internal/a", "*"}] = orhReason{"heavy", "FuzzB still uncovered"}
	_, problems = orhRender(targets, entries, reasons)
	want := []string{
		"reason row for internal/a FuzzA (heavy): the target has an entry now, delete the row",
		"reason row for internal/a FuzzGone: not a registered target",
		"reason row for package cli/cmd (heavy): every target there has an entry now, delete the row",
	}
	sort.Strings(want)
	if strings.Join(problems, "\n") != strings.Join(want, "\n") {
		t.Errorf("problems:\n%s\nwant (sorted):\n%s", strings.Join(problems, "\n"), strings.Join(want, "\n"))
	}
}
