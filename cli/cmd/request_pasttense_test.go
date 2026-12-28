package cmd

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestRequestDecisionPastTense(t *testing.T) {
	for action, want := range map[string]string{
		"approve": "approved",
		"reject":  "rejected",
	} {
		if got := requestDecisionPastTense(action); got != want {
			t.Errorf("requestDecisionPastTense(%q) = %q, want %q", action, got, want)
		}
	}
}

// TestNoNaivePastTenseFormat fails on a format string that builds a past tense
// by appending "d"/"ed" to a %s verb ("rejectd"); use a past-tense helper.
func TestNoNaivePastTenseFormat(t *testing.T) {
	naive := regexp.MustCompile(`%s(?:ed|d)\b`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if naive.MatchString(line) {
				t.Errorf("%s:%d builds a past tense with %%sd/%%sed: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}
