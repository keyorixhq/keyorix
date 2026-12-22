package main

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const (
	repoRoot   = "../../.."
	docTSVPath = repoRoot + "/docs/fuzzing/statevocab-adr-states.tsv"
	classesTSV = repoRoot + "/docs/fuzzing/statevocab-classes.tsv"
)

var spaces = regexp.MustCompile(`\s+`)

// sourceFile maps a row's source column to the file its quote must appear in.
func sourceFile(t *testing.T, src string) string {
	t.Helper()
	switch {
	case strings.HasPrefix(src, "ADR-"):
		m, err := filepath.Glob(repoRoot + "/docs/adr-" + strings.TrimPrefix(src, "ADR-") + "-*.md")
		if err != nil || len(m) != 1 {
			t.Fatalf("source %s: want exactly one docs/adr-%s-*.md, got %v", src, strings.TrimPrefix(src, "ADR-"), m)
		}
		return m[0]
	case src == "models.go comment":
		return repoRoot + "/internal/storage/models/models.go"
	case src == "auth_fsm_intended_test.go":
		return repoRoot + "/server/http/auth_fsm_intended_test.go"
	}
	return repoRoot + "/" + src
}

// TestQuotesAppearInSources fails when a hand-listed row quotes text its source
// does not contain, so the comparison file cannot drift from the ADRs, the
// model comments or the Go tables it cites.
func TestQuotesAppearInSources(t *testing.T) {
	rows, err := ReadDoc(docTSVPath)
	if err != nil {
		t.Fatal(err)
	}
	cache := map[string]string{}
	for _, r := range rows {
		f := sourceFile(t, r.Source)
		text, ok := cache[f]
		if !ok {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatalf("line %d: %v", r.Line, err)
			}
			text = spaces.ReplaceAllString(string(b), " ")
			cache[f] = text
		}
		if !strings.Contains(text, spaces.ReplaceAllString(r.Quote, " ")) {
			t.Errorf("statevocab-adr-states.tsv:%d: quote %q is not in %s", r.Line, r.Quote, r.Source)
		}
	}
}

func TestCommittedFilesParse(t *testing.T) {
	if _, err := ReadDoc(docTSVPath); err != nil {
		t.Fatal(err)
	}
	classes, err := ReadClasses(classesTSV)
	if err != nil {
		t.Fatal(err)
	}
	for k, c := range classes {
		if c.Class == "CANDIDATE-DEFECT" && !strings.Contains(c.Evidence, "private report") {
			t.Errorf("%s: a CANDIDATE-DEFECT row keeps its evidence in the private report; the file may only point there", k)
		}
	}
}

// TestCheckClassesAllowList is the allow-list lint: an unclassified row, a stale
// key and an unknown class each fail, and the planted fixture rows pass.
func TestCheckClassesAllowList(t *testing.T) {
	rows, err := ReadDoc("testdata/doc.txt")
	if err != nil {
		t.Fatal(err)
	}
	cmp := Compare(scanFixture(t), rows)
	full := map[string]ClassRow{}
	for _, l := range [][]Finding{cmp.CodeOnly, cmp.DocOnly, cmp.Transitions} {
		for _, f := range l {
			full[RowKey(f.Key)] = ClassRow{Key: RowKey(f.Key), Class: "UNCLEAR", Evidence: "fixture"}
		}
	}
	for _, k := range cmp.NoDocRows {
		full[typeRowKey(k)] = ClassRow{Key: typeRowKey(k), Class: "UNCLEAR", Evidence: "fixture"}
	}
	if len(full) < 2 {
		t.Fatalf("fixture produced %d rows; the lint would be vacuous", len(full))
	}
	if errs := CheckClasses(cmp, full); len(errs) != 0 {
		t.Fatalf("complete classification rejected: %v", errs)
	}

	missing := map[string]ClassRow{}
	var dropped string
	for k, v := range full {
		if dropped == "" {
			dropped = k
			continue
		}
		missing[k] = v
	}
	if errs := CheckClasses(cmp, missing); len(errs) != 1 || !strings.Contains(errs[0], "unclassified row: "+dropped) {
		t.Errorf("dropped row %s not reported: %v", dropped, errs)
	}

	stale := map[string]ClassRow{"gone.Type.Field=old": {Key: "gone.Type.Field=old", Class: "UNCLEAR", Evidence: "x", Line: 9}}
	maps.Copy(stale, full)
	if errs := CheckClasses(cmp, stale); len(errs) != 1 || !strings.Contains(errs[0], "stale or unknown class key") {
		t.Errorf("stale key not reported: %v", errs)
	}
}

func TestReadClassesRejectsBadRows(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"class": "k\tNOPE\te\n",
		"cols":  "k\tUNCLEAR\n",
		"empty": "k\tUNCLEAR\t \n",
		"dup":   "k\tUNCLEAR\te\nk\tUNCLEAR\te\n",
	} {
		p := filepath.Join(dir, name+".tsv")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadClasses(p); err == nil {
			t.Errorf("%s: bad classification file accepted", name)
		}
	}
}

// TestRenderKeepsCandidateEvidencePrivate pins the registry rule: the public
// report never carries the evidence of a CANDIDATE-DEFECT row.
func TestRenderKeepsCandidateEvidencePrivate(t *testing.T) {
	res := scanFixture(t)
	rows, err := ReadDoc("testdata/doc.txt")
	if err != nil {
		t.Fatal(err)
	}
	cmp := Compare(res, rows)
	if len(cmp.DocOnly) == 0 {
		t.Fatal("fixture has no doc-only row to classify")
	}
	classes := map[string]ClassRow{}
	for _, l := range [][]Finding{cmp.CodeOnly, cmp.DocOnly, cmp.Transitions} {
		for _, f := range l {
			classes[RowKey(f.Key)] = ClassRow{Class: "CANDIDATE-DEFECT", Evidence: "SECRET-EVIDENCE-TEXT"}
		}
	}
	for _, k := range cmp.NoDocRows {
		classes[typeRowKey(k)] = ClassRow{Class: "CANDIDATE-DEFECT", Evidence: "SECRET-EVIDENCE-TEXT"}
	}
	text := Render(res, cmp, classes)
	if strings.Contains(text, "SECRET-EVIDENCE-TEXT") || !strings.Contains(text, "needs owner decision") {
		t.Fatalf("candidate evidence leaked or the placeholder is missing:\n%s", text)
	}
	if strings.Contains(text, "UNCLASSIFIED") {
		t.Fatalf("a classified row rendered as unclassified:\n%s", text)
	}
}
