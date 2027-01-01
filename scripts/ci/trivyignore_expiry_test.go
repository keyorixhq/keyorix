package ci_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// trivyIgnoreLeadDays is how many days before an `exp:` date the nightly job
// starts reporting it (due row, then an expired row). Trivy treats an expired
// ignore as no ignore, so on the expiry day the blocking `scan` check
// (trivy.yml) is red on every PR and on main. The lead leaves a month to
// re-verify the justification and extend the date.
const trivyIgnoreLeadDays = 30

// trivyIgnoreEntry is one suppression line of .trivyignore.
type trivyIgnoreEntry struct {
	line   int
	id     string
	exp    string // value after "exp:", "" when absent or empty
	hasExp bool
	why    string // the comment block directly above the entry
}

// parseTrivyIgnore reads the .trivyignore line format: `<ID> [exp:YYYY-MM-DD]`,
// `#` comment lines, blank lines. The comment lines directly above an entry
// (up to the previous blank line or entry) are its justification.
func parseTrivyIgnore(src string) []trivyIgnoreEntry {
	var entries []trivyIgnoreEntry
	var comment []string
	for i, raw := range strings.Split(src, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case line == "":
			comment = nil
		case strings.HasPrefix(line, "#"):
			comment = append(comment, strings.TrimSpace(strings.TrimPrefix(line, "#")))
		default:
			fields := strings.Fields(line)
			e := trivyIgnoreEntry{line: i + 1, id: fields[0], why: strings.Join(comment, " ")}
			for _, f := range fields[1:] {
				if v, ok := strings.CutPrefix(f, "exp:"); ok {
					e.exp, e.hasExp = v, true
				}
			}
			entries = append(entries, e)
			comment = nil
		}
	}
	return entries
}

func shortWhy(why string) string {
	why = strings.Join(strings.Fields(why), " ")
	if why == "" {
		return "(no justification comment above the entry)"
	}
	if r := []rune(why); len(r) > 160 {
		why = string(r[:160]) + "..."
	}
	return why
}

// trivyIgnoreProblems returns one message per entry that is missing its
// expiry, has an unparseable one, or (when today is non-zero) is expired or
// within trivyIgnoreLeadDays of expiring. It never reads the clock: the caller
// passes today, which is what lets the tests pin any date.
func trivyIgnoreProblems(entries []trivyIgnoreEntry, today time.Time) []string {
	var out []string
	for _, e := range entries {
		name := fmt.Sprintf(".trivyignore:%d: %s", e.line, e.id)
		if !e.hasExp || e.exp == "" {
			out = append(out, fmt.Sprintf("%s has no exp:YYYY-MM-DD (every suppression needs an expiry). Justification: %s", name, shortWhy(e.why)))
			continue
		}
		exp, err := time.Parse(guardrules.DateLayout, e.exp)
		if err != nil {
			out = append(out, fmt.Sprintf("%s has exp:%s, not a YYYY-MM-DD date. Justification: %s", name, e.exp, shortWhy(e.why)))
			continue
		}
		if today.IsZero() {
			continue
		}
		days := guardrules.DaysLeft(exp, today)
		switch {
		case days < 0:
			out = append(out, fmt.Sprintf("%s expired on %s (%d day(s) ago): Trivy now treats it as no ignore and the scan check is red. Re-verify the justification, then extend exp: in .trivyignore. Justification: %s", name, e.exp, -days, shortWhy(e.why)))
		case days <= trivyIgnoreLeadDays:
			out = append(out, fmt.Sprintf("%s expires on %s, %d day(s) left (lead time %d): re-verify the justification, then extend exp: in .trivyignore before the scan check goes red. Justification: %s", name, e.exp, days, trivyIgnoreLeadDays, shortWhy(e.why)))
		}
	}
	return out
}

func mustDay(t *testing.T, s string) time.Time {
	t.Helper()
	d, err := time.Parse(guardrules.DateLayout, s)
	if err != nil {
		t.Fatalf("bad test date %q: %v", s, err)
	}
	return d
}

// trivyIgnoreRenewBy is the date CheckExpiry gets instead of the raw exp:. The
// nightly job warns (due row) WarnDays before the date it is given and reports
// an expired row the day after it, so passing exp minus (lead - WarnDays)
// makes the due row start trivyIgnoreLeadDays before exp and the expired row
// start that many minus WarnDays days before exp. Both reach the nightly report
// table and issue; neither reads as a broken check (exit 3). Trivy itself
// drops an ignore once exp has begun, so exp-1 is the last day it is green.
func trivyIgnoreRenewBy(exp time.Time) string {
	return exp.AddDate(0, 0, -(trivyIgnoreLeadDays - guardrules.WarnDays)).Format(guardrules.DateLayout)
}

// trivyIgnoreExpiries checks presence and format of every exp: in the file and
// returns one Expiry per valid entry, its date moved to the renew-by day. The
// callers pass each to guardrules.CheckExpiry (which the repo guard only allows
// inside a Test*NotExpired function). It never reads the clock or the nightly
// variable: CheckExpiry does, and only when the nightly job sets it.
func trivyIgnoreExpiries(t testing.TB, path string) []guardrules.Expiry {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- fixed, repo-relative test path
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	entries := parseTrivyIgnore(string(data))
	if len(entries) == 0 {
		t.Fatalf("%s has no suppression lines: parser or file moved (delete this test with the file)", path)
	}
	for _, p := range trivyIgnoreProblems(entries, time.Time{}) {
		t.Error(p)
	}
	var out []guardrules.Expiry
	for _, e := range entries {
		exp, err := time.Parse(guardrules.DateLayout, e.exp)
		if !e.hasExp || e.exp == "" || err != nil {
			continue // reported above
		}
		out = append(out, guardrules.Expiry{
			Source:  fmt.Sprintf(".trivyignore:%d", e.line),
			Key:     e.id + " (Trivy exp:" + e.exp + ")",
			Expires: trivyIgnoreRenewBy(exp),
			Note:    shortWhy(e.why),
		})
	}
	return out
}

// TestTrivyignoreNotExpired is the real-file half. At PR time (no
// KEYORIX_GUARD_EXPIRY_TODAY) it checks presence and format of every exp:
// (docs/guard-rollout-contract.md rule 1: no calendar at PR time). The nightly
// job on main sets the variable: CheckExpiry then writes a due row from
// trivyIgnoreLeadDays before the first date and an expired row (explained
// failure) from trivyIgnoreLeadDays-WarnDays before it. Incident: every `exp:`
// in .trivyignore was 2027-01-01 and the scan check went red on every PR that day.
func TestTrivyignoreNotExpired(t *testing.T) {
	for _, e := range trivyIgnoreExpiries(t, "../../.trivyignore") {
		guardrules.CheckExpiry(t, e)
	}
}

// TestTrivyignoreLeadReachesNightlyReportNotExpired (named so: CheckExpiry
// callers must end in NotExpired) runs the real-file check the way the
// nightly job does and reads back what it wrote: inside the lead window the
// rows are due (test passes, rows in the TSV), from 23 days before exp they are
// expired (explained failure), and before the window nothing is written.
func TestTrivyignoreLeadReachesNightlyReportNotExpired(t *testing.T) {
	src := "# why one\nKSV-0041 exp:2027-07-01\n\n# why two\nKSV-0125 exp:2027-07-01\n"
	file := filepath.Join(t.TempDir(), ".trivyignore")
	if err := os.WriteFile(file, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		today      string
		wantState  string // "" = no rows
		wantFailed bool
	}{
		{"2027-05-31", "", false},       // 31 days before exp
		{"2027-06-01", "due", false},    // 30 days: lead starts
		{"2027-06-05", "due", false},    // the reviewer's case
		{"2027-06-08", "due", false},    // renew-by day itself
		{"2027-06-09", "expired", true}, // 22 days before exp
		{"2027-06-10", "expired", true},
	}
	for _, tc := range cases {
		t.Run(tc.today, func(t *testing.T) {
			report := filepath.Join(t.TempDir(), "r.tsv")
			t.Setenv(guardrules.EnvExpiryToday, tc.today)
			t.Setenv(guardrules.EnvExpiryReport, report)
			inner := &recordingTB{TB: t}
			for _, e := range trivyIgnoreExpiries(inner, file) {
				guardrules.CheckExpiry(inner, e)
			}
			if inner.failed != tc.wantFailed {
				t.Fatalf("failed=%v, want %v: %q", inner.failed, tc.wantFailed, inner.errs)
			}
			raw, err := os.ReadFile(report) // #nosec G304 -- test temp file
			if tc.wantState == "" {
				if err == nil && len(raw) != 0 {
					t.Fatalf("no row expected, got %q", raw)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			rows := strings.Split(strings.TrimSpace(string(raw)), "\n")
			if len(rows) != 2 {
				t.Fatalf("want 2 rows, got %q", rows)
			}
			for _, r := range rows {
				f := strings.Split(r, "\t")
				if f[0] != tc.wantState || !strings.HasPrefix(f[3], ".trivyignore:") || !strings.Contains(f[4], "Trivy exp:2027-07-01") {
					t.Errorf("bad row %q, want state %s", r, tc.wantState)
				}
			}
		})
	}
}

// recordingTB captures Error/Errorf/Fatalf from the code under test instead of
// failing the real test, so the test above can assert on the failure.
type recordingTB struct {
	testing.TB
	failed bool
	errs   []string
}

func (r *recordingTB) Error(args ...any) {
	r.failed = true
	r.errs = append(r.errs, fmt.Sprint(args...))
}

func (r *recordingTB) Errorf(format string, args ...any) {
	r.failed = true
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
}

func (r *recordingTB) Fatalf(format string, args ...any) {
	r.Errorf(format, args...)
	panic("recordingTB: unexpected Fatalf: " + r.errs[len(r.errs)-1])
}

func (r *recordingTB) Fatal(args ...any) {
	r.Error(args...)
	panic("recordingTB: unexpected Fatal")
}

func TestTrivyignoreExpiryRule(t *testing.T) {
	today := mustDay(t, "2027-01-01")
	at := func(days int) string { return today.AddDate(0, 0, days).Format(guardrules.DateLayout) }

	cases := []struct {
		name string
		src  string
		want []string // substrings of the one expected problem; nil = clean
	}{
		{"expired", "# why it holds\nKSV-0041 exp:" + at(-1), []string{"KSV-0041", "expired on 2026-12-31", "why it holds"}},
		{"expires today", "# why\nKSV-0041 exp:" + at(0), []string{"0 day(s) left"}},
		{"29 days", "# why\nKSV-0041 exp:" + at(29), []string{"29 day(s) left"}},
		{"30 days is inside the lead", "# why\nKSV-0041 exp:" + at(30), []string{"30 day(s) left"}},
		{"31 days", "# why\nKSV-0041 exp:" + at(31), nil},
		{"no exp", "# why it holds\nKSV-0041", []string{"no exp:YYYY-MM-DD", "why it holds"}},
		{"empty exp", "# why\nKSV-0041 exp:", []string{"no exp:YYYY-MM-DD"}},
		{"malformed date", "# why\nKSV-0041 exp:2027-13-45", []string{"exp:2027-13-45, not a YYYY-MM-DD"}},
		{"malformed word", "# why\nKSV-0041 exp:tomorrow", []string{"exp:tomorrow, not a YYYY-MM-DD"}},
		{"slashed date", "# why\nKSV-0041 exp:2027/07/01", []string{"not a YYYY-MM-DD"}},
		{"comment-only and blank lines", "# only a comment\n\n   \n# another\n", nil},
		{"empty file", "", nil},
		{"comment mentioning exp: is not an entry", "# KSV-0041 exp:2020-01-01 was the old date\nKSV-0041 exp:" + at(200), nil},
		{"justification is the block directly above", "# other entry's text\n\n# this one\nKSV-0125 exp:" + at(3), []string{"this one"}},
		{"no comment above", "KSV-0125 exp:" + at(3), []string{"no justification comment"}},
		{"two entries, one bad", "# a\nKSV-0041 exp:" + at(200) + "\n\n# b\nKSV-0125 exp:" + at(5), []string{".trivyignore:5: KSV-0125"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := trivyIgnoreProblems(parseTrivyIgnore(tc.src), today)
			wantN := 0
			if tc.want != nil {
				wantN = 1
			}
			if len(got) != wantN {
				t.Fatalf("got %d problem(s), want %d: %q", len(got), wantN, got)
			}
			for _, sub := range tc.want {
				if !strings.Contains(got[0], sub) {
					t.Errorf("problem %q lacks %q", got[0], sub)
				}
			}
		})
	}

	t.Run("no date injected: only presence and format", func(t *testing.T) {
		src := "# a\nKSV-1 exp:2000-01-01\n# b\nKSV-2\n# c\nKSV-3 exp:nope\n"
		got := trivyIgnoreProblems(parseTrivyIgnore(src), time.Time{})
		if len(got) != 2 {
			t.Fatalf("want 2 problems (missing, malformed), got %q", got)
		}
	})
}

// TestTrivyignoreExpiryReplaysIncident runs the rule over a copy of the real
// .trivyignore as it was on main on 2026-12-31 (three entries, all
// exp:2027-01-01): green two months out, red inside the lead window and on
// the day, each failure naming the entry and its justification.
func TestTrivyignoreExpiryReplaysIncident(t *testing.T) {
	data, err := os.ReadFile("testdata/trivyignore-main-2026-12-31.txt") // #nosec G304 -- fixed test path
	if err != nil {
		t.Fatal(err)
	}
	entries := parseTrivyIgnore(string(data))
	if len(entries) != 3 {
		t.Fatalf("fixture should have 3 entries, parsed %d", len(entries))
	}
	if got := trivyIgnoreProblems(entries, mustDay(t, "2026-10-01")); len(got) != 0 {
		t.Errorf("91 days ahead must be green, got %q", got)
	}
	for _, day := range []string{"2026-12-02", "2027-01-01", "2027-01-02"} {
		got := trivyIgnoreProblems(entries, mustDay(t, day))
		if len(got) != 3 {
			t.Fatalf("%s: want 3 problems, got %q", day, got)
		}
	}
	got := trivyIgnoreProblems(entries, mustDay(t, "2027-01-01"))
	for i, id := range []string{"KSV-0041", "KSV-0041", "KSV-0125"} {
		if !strings.Contains(got[i], id) {
			t.Errorf("problem %d lacks %s: %s", i, id, got[i])
		}
	}
	if !strings.Contains(got[2], "trusted-registry policy") && !strings.Contains(got[2], "own published image") {
		t.Errorf("problem for KSV-0125 does not quote its justification: %s", got[2])
	}
}
