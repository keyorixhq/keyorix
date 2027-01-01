package cmd

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// literalDateRE matches a calendar date written out in text a user reads or copies:
// 2026-12-31, 2027-01-31T00:00:00Z, 2028-06-30. The year is 2020-2099, so a layout
// string such as "2006-01-02" and an identifier such as "update-2026" do not match.
var literalDateRE = regexp.MustCompile(`\b20[2-9][0-9]-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])`)

// TestHelpAndUsageText_NoLiteralDates: no string in the CLI's own (non-test) source
// carries a literal calendar date. PILOT-WALK-6 F7: a pilot user who pasted
// `--expires 2026-12-31` after that day got "expires_at must be in the future"; the
// same applies to `--since` and billing windows once the example is old, and an
// example that is in the future today is in the past later. The text shows a
// placeholder (<RFC3339-date>) or the format (YYYY-MM-DDTHH:MM:SSZ) instead.
//
// This is stricter than "a date that is in the past or within a year": it does not
// read the clock, because a guard that compares dates with today turns red for every
// PR on one calendar day (docs/guard-rollout-contract.md rule 1, enforced by
// TestGuardTestsDoNotReadTheCalendar). A string that really must hold a date (a
// fixture in non-test code) does not exist today; if one is added, move it to a test
// file or build it with time.Date.
//
// What it does not see: a date assembled at run time, a date in a comment, and a
// date outside cli/cmd (docs/cli-reference.md and the man page are generated from
// this text and checked by TestCLIReferenceIsFresh).
func TestHelpAndUsageText_NoLiteralDates(t *testing.T) {
	g := guardrules.Rollout(t)
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(names)
	files := 0
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name) // #nosec G304 -- glob of the package directory
		if err != nil {
			t.Fatal(err)
		}
		files++
		found, err := literalDatesIn(name, src)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range found {
			g.Errorf("%s: string contains the literal date %q. A literal date goes stale: use a placeholder such as <RFC3339-date> or the format YYYY-MM-DDTHH:MM:SSZ.", f.pos, f.date)
		}
	}
	if files < 50 {
		g.Fatalf("scanned only %d source files in cli/cmd; the glob stopped seeing the package", files)
	}
}

// TestHelpAndUsageText_NoLiteralDates_SeesADate proves the scanner on a known-bad and
// a known-good source, so a green guard is not a scanner that finds nothing.
func TestHelpAndUsageText_NoLiteralDates_SeesADate(t *testing.T) {
	bad := `package x

var ex = ` + "`keyorix risk add --expires 2027-01-31T00:00:00Z`" + `

func f() error { return fmt.Errorf("want RFC3339 (e.g. 2026-12-31T23:59:59Z)") }
`
	got, err := literalDatesIn("bad.go", []byte(bad))
	if err != nil {
		t.Fatal(err)
	}
	var dates []string
	for _, f := range got {
		dates = append(dates, f.date)
	}
	if want := []string{"2027-01-31", "2026-12-31"}; fmt.Sprint(dates) != fmt.Sprint(want) {
		t.Fatalf("dates found = %v, want %v", dates, want)
	}

	good := `package x

// 2026-12-31 in a comment is not user-visible text.
const layout = "2006-01-02"

var ex = "keyorix trust keygen --key-id update-2026 --valid-until <YYYY-MM-DD> (e.g. YYYY-MM-DDTHH:MM:SSZ)"
`
	got, err = literalDatesIn("good.go", []byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("known-good source flagged: %+v", got)
	}
}

type literalDate struct {
	pos  string
	date string
}

// literalDatesIn returns every literal date inside a string literal of one Go file.
func literalDatesIn(name string, src []byte) ([]literalDate, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var out []literalDate
	ast.Inspect(file, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		text, err := strconv.Unquote(lit.Value)
		if err != nil {
			text = lit.Value
		}
		for _, d := range literalDateRE.FindAllString(text, -1) {
			out = append(out, literalDate{pos: fset.Position(lit.Pos()).String(), date: d})
		}
		return true
	})
	return out, nil
}
