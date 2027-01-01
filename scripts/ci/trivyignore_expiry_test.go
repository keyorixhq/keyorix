package ci_test

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// trivyIgnoreLeadDays is how many days before an `exp:` date the guard goes
// red. Trivy treats an expired ignore as no ignore, so on the expiry day the
// blocking `scan` check (trivy.yml) is red on every PR and on main. The lead
// leaves a month to re-verify the justification and extend the date.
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

// TestTrivyignoreNotExpired is the real-file half. At PR time (no
// KEYORIX_GUARD_EXPIRY_TODAY) it checks presence and format of every exp:
// (docs/guard-rollout-contract.md rule 1: no calendar at PR time). The nightly
// job on main sets the variable and runs every Test*NotExpired, so it also
// fails 30 days before the first date, reports due rows through CheckExpiry,
// and keeps the issue open. Incident: every `exp:` in .trivyignore was
// 2027-01-01 and the scan check went red on every PR that day.
func TestTrivyignoreNotExpired(t *testing.T) {
	data, err := os.ReadFile("../../.trivyignore") // #nosec G304 -- fixed, repo-relative test path
	if err != nil {
		t.Fatalf("reading .trivyignore: %v", err)
	}
	entries := parseTrivyIgnore(string(data))
	if len(entries) == 0 {
		t.Fatal(".trivyignore has no suppression lines: parser or file moved (delete this test with the file)")
	}
	var today time.Time
	if s := os.Getenv(guardrules.EnvExpiryToday); s != "" {
		today, err = time.Parse(guardrules.DateLayout, s)
		if err != nil {
			t.Fatalf("%s=%q is not YYYY-MM-DD: %v", guardrules.EnvExpiryToday, s, err)
		}
	}
	for _, p := range trivyIgnoreProblems(entries, today) {
		t.Error(p)
	}
	for _, e := range entries {
		if !e.hasExp || e.exp == "" {
			continue // reported above
		}
		guardrules.CheckExpiry(t, guardrules.Expiry{
			Source:  fmt.Sprintf(".trivyignore:%d", e.line),
			Key:     e.id,
			Expires: e.exp,
			Note:    shortWhy(e.why),
		})
	}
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
