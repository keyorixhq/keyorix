package ci_test

// TARGETS-MARKERS-LINT-1: a generic MARKERS value turns the oracle-health runner's
// WRONG-MARKER check off.
//
// oracle-health.sh calls a planted run DETECTED only when every marker string is in
// the failing output; a bare "--- FAIL" is in every failing Go test log, so an
// unrelated failure (a build break of the plant, a harness bug, a timeout in the
// wrong place) counts as a catch and the entry can no longer say "the oracle I
// name is the one that fired". An entry has to name the check (for example
// "M4 SUBJECT", "M6 HTML STRUCTURE").
//
// What this scans: every `MARKERS=` line of the oracle-health registries
// (scripts/fuzzing/oracle-health/entries.d and dashdiag.d) and, should one ever
// appear there, of scripts/fuzzing/targets.conf and targets.d/*. (Today the
// targets files hold `pkg|Fuzz|fuzztime` lines and no marker at all; the scan keeps
// it that way.)
//
// A marker is generic when EVERY ` || `-separated part of it is a failure banner
// with no check name: "--- FAIL", "FAIL", "--- FAIL:", "FAIL:", a bare "panic:", or
// "--- FAIL: <the entry's own TARGET>" (the harness name says which test failed, not
// which check). One specific part is enough to make the whole marker specific,
// because the runner requires all parts.
//
// The entries that were generic when this lint was added are listed, one row each
// with a reason, as one file each under scripts/fuzzing/oracle-health/generic-markers-exempt.d/. It is
// a ratchet: a new or edited entry with a generic marker fails here unless someone
// adds a row (a visible review decision), a row whose entry is gone or no longer
// generic fails (delete it), and the list may not grow past exemptCeiling. Narrow an
// entry's MARKERS to the check its plant trips and delete its row.
//
// Not covered: whether a specific-looking marker really is the check the plant trips
// (a marker that never appears in any log would make the entry WRONG-MARKER at the
// next oracle-health run, which is the runner's job to report).

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// exemptCeiling is the number of exempt rows at the time the lint was added. Lower it
// as rows are removed; raising it needs a reason in review.
const exemptCeiling = 448

const fuzzingDir = "../fuzzing"

// markerLintFile is one conf file with the MARKERS value and TARGET it carries.
type markerLintFile struct {
	rel    string // path relative to scripts/fuzzing, slash separated
	marker string
	target string
}

func isGenericMarker(marker, target string) bool {
	for p := range strings.SplitSeq(marker, " || ") {
		p = strings.TrimSpace(p)
		switch p {
		case "--- FAIL", "FAIL", "--- FAIL:", "FAIL:", "panic:", "":
			continue
		}
		if target != "" && (p == "--- FAIL: "+target || p == "FAIL: "+target) {
			continue
		}
		return false
	}
	return true
}

// readMarkerLintFile returns the file's MARKERS value (ok=false when it has none).
func readMarkerLintFile(t *testing.T, root, rel string) (f markerLintFile, ok bool) {
	t.Helper()
	fh, err := os.Open(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("open %s: %v", rel, err)
	}
	defer func() { _ = fh.Close() }()
	f.rel = rel
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "MARKERS="):
			f.marker, ok = strings.TrimPrefix(line, "MARKERS="), true
		case strings.HasPrefix(line, "TARGET="):
			f.target = strings.TrimSpace(strings.TrimPrefix(line, "TARGET="))
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return f, ok
}

// markerLintScope lists the files the lint reads, relative to root (scripts/fuzzing).
func markerLintScope(t *testing.T, root string) []string {
	t.Helper()
	var rels []string
	for _, pat := range []string{
		"oracle-health/entries.d/*.conf",
		"oracle-health/dashdiag.d/*.conf",
		"targets.d/*.conf",
		"targets.conf",
	} {
		m, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(pat)))
		if err != nil {
			t.Fatalf("glob %s: %v", pat, err)
		}
		for _, p := range m {
			rel, err := filepath.Rel(root, p)
			if err != nil {
				t.Fatalf("rel %s: %v", p, err)
			}
			rels = append(rels, filepath.ToSlash(rel))
		}
	}
	sort.Strings(rels)
	return rels
}

// exemptDir holds the exempt rows, one file per entry (a flat shared list is refused
// by internal/core/guards TestNoNewSingleFileAllowlist).
const exemptDir = "oracle-health/generic-markers-exempt.d"

// readExempt parses the exempt fragments: one `<path relative to scripts/fuzzing><TAB><reason>`
// row per file, named after the path with "/" replaced by "__" plus ".tsv".
func readExempt(t *testing.T, root string) (rows map[string]string, problems []string) {
	t.Helper()
	rows = map[string]string{}
	files, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(exemptDir), "*.tsv"))
	if err != nil {
		t.Fatalf("glob %s: %v", exemptDir, err)
	}
	sort.Strings(files)
	for _, file := range files {
		rel := exemptDir + "/" + filepath.Base(file)
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		var data []string
		for line := range strings.SplitSeq(string(b), "\n") {
			if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
				continue
			}
			data = append(data, line)
		}
		if len(data) != 1 {
			problems = append(problems, rel+": want exactly one `<path><TAB><reason>` row, got "+strconv.Itoa(len(data)))
			continue
		}
		path, reason, found := strings.Cut(data[0], "\t")
		if !found || strings.TrimSpace(path) == "" || strings.TrimSpace(reason) == "" {
			problems = append(problems, rel+": needs `<path><TAB><reason>`")
			continue
		}
		if want := strings.ReplaceAll(path, "/", "__") + ".tsv"; filepath.Base(file) != want {
			problems = append(problems, rel+": file name does not match its row's path, want "+want)
			continue
		}
		if _, dup := rows[path]; dup {
			problems = append(problems, rel+": duplicate row for "+path)
		}
		rows[path] = reason
	}
	return rows, problems
}

// lintMarkers returns every violation under root (a scripts/fuzzing layout).
func lintMarkers(t *testing.T, root string, exempt map[string]string) []string {
	t.Helper()
	var problems []string
	generic := map[string]bool{}
	for _, rel := range markerLintScope(t, root) {
		f, ok := readMarkerLintFile(t, root, rel)
		if !ok || !isGenericMarker(f.marker, f.target) {
			continue
		}
		generic[rel] = true
		if _, listed := exempt[rel]; !listed {
			problems = append(problems, rel+": MARKERS="+strings.TrimSpace(f.marker)+" is a generic failure banner; "+
				"name the check the plant trips (the text its t.Fatalf prints), or the runner cannot tell a catch from an unrelated failure")
		}
	}
	for rel := range exempt {
		if !generic[rel] {
			problems = append(problems, exemptDir+": row "+rel+
				" is stale (the file is gone or its MARKERS is no longer generic): delete its fragment file")
		}
	}
	sort.Strings(problems)
	return problems
}

func TestFuzzMarkers_NoGenericMarkers(t *testing.T) {
	exempt, problems := readExempt(t, fuzzingDir)
	problems = append(problems, lintMarkers(t, fuzzingDir, exempt)...)
	if len(exempt) > exemptCeiling {
		problems = append(problems, exemptDir+" has "+strconv.Itoa(len(exempt))+
			" rows, above exemptCeiling "+strconv.Itoa(exemptCeiling)+": the exempt list may only shrink")
	}
	for _, p := range problems {
		t.Error(p)
	}
	t.Logf("%d entries still carry an exempt generic marker (ceiling %d)", len(exempt), exemptCeiling)
}

// TestFuzzMarkers_LintRedGreen calibrates the lint in both directions on fixtures.
func TestFuzzMarkers_LintRedGreen(t *testing.T) {
	for marker, want := range map[string]bool{
		"--- FAIL":                          true,
		"--- FAIL: ":                        true,
		"FAIL":                              true,
		"panic: ":                           true,
		"--- FAIL || panic:":                true,
		"--- FAIL: FuzzSomething":           true, // the harness's own name, not a check
		"M6 HTML STRUCTURE":                 false,
		"--- FAIL || M4 SUBJECT":            false, // the runner needs every part: one specific part is enough
		"--- FAIL: TestX/zero_x-coordinate": false,
		"CANARY LEAK":                       false,
		"panic: runtime error: index out of range": false,
	} {
		if got := isGenericMarker(marker, "FuzzSomething"); got != want {
			t.Errorf("isGenericMarker(%q) = %v, want %v", marker, got, want)
		}
	}

	write := func(root, rel, body string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root := t.TempDir()
	write(root, "oracle-health/entries.d/good.conf", "TARGET=FuzzA\nMARKERS=M4 SUBJECT\n")
	write(root, "oracle-health/entries.d/exempt.conf", "TARGET=FuzzA\nMARKERS=--- FAIL\n")
	write(root, "targets.conf", "# no marker here\ninternal/x|FuzzX|1h\n")
	exempt := map[string]string{"oracle-health/entries.d/exempt.conf": "legacy"}
	if got := lintMarkers(t, root, exempt); len(got) != 0 {
		t.Fatalf("clean fixture reported problems: %v", got)
	}

	// Red 1: a new entry with a generic marker.
	write(root, "oracle-health/entries.d/bad.conf", "TARGET=FuzzA\nMARKERS=--- FAIL\n")
	if got := lintMarkers(t, root, exempt); len(got) != 1 || !strings.Contains(got[0], "entries.d/bad.conf") {
		t.Fatalf("a generic marker in a new entry was not reported exactly once: %v", got)
	}
	// Red 2: a targets file that sets a generic marker.
	write(root, "targets.d/x__FuzzX.conf", "MARKERS=panic: \ninternal/x|FuzzX|1h\n")
	if got := lintMarkers(t, root, exempt); len(got) != 2 {
		t.Fatalf("a generic marker in targets.d was not reported: %v", got)
	}
	// Red 3: a stale exempt row (the entry was narrowed but the row stayed).
	write(root, "oracle-health/entries.d/exempt.conf", "TARGET=FuzzA\nMARKERS=M6 HTML STRUCTURE\n")
	if got := lintMarkers(t, root, exempt); !strings.Contains(strings.Join(got, "\n"), "is stale") {
		t.Fatalf("a stale exempt row was not reported: %v", got)
	}
}
