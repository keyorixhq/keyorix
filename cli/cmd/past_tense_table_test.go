package cmd

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// #6126 (`access request 7 was rejectd`) was fixed by routing the request review
// verb through requestDecisionPastTense (5c46a3f87), sibling of #6091 in
// accessreview.go. These tests keep the whole class out: every verb a CLI
// confirmation turns into a past tense is in the table below, and no code in the
// package builds a past tense by concatenating "d" or "ed" onto a verb.

// TestPastTenseHelpers_EveryAcceptedVerb: each helper is checked over every action its
// command accepts (request review: approve|reject; access-review campaign decide:
// attest|revoke). A verb that ends in "e" ("approve") gets the right answer from a
// naive "+d" too, so "reject" and "attest" are the rows that catch the bug.
func TestPastTenseHelpers_EveryAcceptedVerb(t *testing.T) {
	table := []struct {
		command string
		fn      func(string) string
		verb    string
		want    string
	}{
		{"request review", requestDecisionPastTense, "approve", "approved"},
		{"request review", requestDecisionPastTense, "reject", "rejected"},
		{"access-review campaign decide", campaignDecisionPastTense, "attest", "attested"},
		{"access-review campaign decide", campaignDecisionPastTense, "revoke", "revoked"},
	}
	for _, tc := range table {
		got := tc.fn(tc.verb)
		if got != tc.want {
			t.Errorf("%s: past tense of %q = %q, want %q", tc.command, tc.verb, got, tc.want)
		}
		if broken := tc.verb + "d"; got == broken && !strings.HasSuffix(tc.verb, "e") {
			t.Errorf("%s: past tense of %q is the naive %q", tc.command, tc.verb, broken)
		}
		if !strings.HasSuffix(got, "ed") {
			t.Errorf("%s: past tense of %q = %q does not end in -ed", tc.command, tc.verb, got)
		}
	}
}

// TestNoNaivePastTenseConcat is the sibling of TestNoNaivePastTenseFormat for the
// concatenation spelling: `action + "d"` / `verb + "ed"`. A string that is only
// "d" or "ed" appended to a non-literal operand is how "rejectd" and "attestd" are
// made.
func TestNoNaivePastTenseConcat(t *testing.T) {
	g := guardrules.Rollout(t)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	scanned := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name) // #nosec G304 -- glob of the package directory
		if err != nil {
			t.Fatal(err)
		}
		scanned++
		hits, err := naivePastTenseConcats(name, src)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range hits {
			g.Errorf("%s builds a past tense by appending d/ed to a verb; use a past-tense helper like requestDecisionPastTense", h)
		}
	}
	if scanned < 50 {
		t.Fatalf("scanned only %d source files in cli/cmd; the glob stopped seeing the package", scanned)
	}
}

// TestNoNaivePastTenseConcat_SeesTheBug proves the scanner on the exact shape of
// #6126 and on spellings that are fine.
func TestNoNaivePastTenseConcat_SeesTheBug(t *testing.T) {
	bad := `package x

func f(action string) string { return action + "d" }
func g(verb string) string    { return verb + "ed" }
func h(verb string) string    { return fmt.Sprintf("was %s", verb+"d") }
`
	hits, err := naivePastTenseConcats("bad.go", []byte(bad))
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 3 {
		t.Fatalf("known-bad source: %d hits (%v), want 3", len(hits), hits)
	}
	good := `package x

func f(n int) string { return strconv.Itoa(n) + "d" } // 5d: a duration suffix
func g() string      { return "reject" + "ed" }
func h(a, b string) string { return a + b }
`
	hits, err = naivePastTenseConcats("good.go", []byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 0 {
		t.Fatalf("known-good source flagged: %v", hits)
	}
}

// naivePastTenseConcats returns the position of every `<expr> + "d"` or
// `<expr> + "ed"` where <expr> is an identifier or a field/selector (a variable
// holding a verb). Concatenations onto a call result (strconv.Itoa(n) + "d") and onto
// a literal are left alone: they are durations and constants, not a verb variable.
func naivePastTenseConcats(name string, src []byte) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var out []string
	ast.Inspect(file, func(n ast.Node) bool {
		bin, ok := n.(*ast.BinaryExpr)
		if !ok || bin.Op != token.ADD {
			return true
		}
		lit, ok := bin.Y.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		if s, err := strconv.Unquote(lit.Value); err != nil || (s != "d" && s != "ed") {
			return true
		}
		switch bin.X.(type) {
		case *ast.Ident, *ast.SelectorExpr:
			out = append(out, fset.Position(bin.Pos()).String())
		}
		return true
	})
	return out, nil
}
