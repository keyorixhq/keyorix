package guardrules

import (
	"strings"
	"testing"
)

// Mutant calibration (RATCHET-MUTANT-1). A guard nobody has watched fail is not
// a guard: a guard's decision logic is a pure function of the facts it scanned
// (`check(facts) []finding`), and its calibration test feeds that function one or
// more clean inputs (no finding) and one or more MUTANTS, minimal inputs that break
// the invariant (a finding naming the breakage). Without the mutant the guard may
// be green only because the scan found nothing or the comparison went slack.
// docs/guard-mutants.d lists which guard each calibration covers.

// Case is one calibration input. A clean case has Want == ""; a mutant has the
// substring its finding must contain.
type Case[T any] struct {
	Name  string
	Input T
	Want  string
}

// Clean is a case the guard must accept.
func Clean[T any](name string, in T) Case[T] { return Case[T]{Name: name, Input: in} }

// Mutant is a case the guard must reject with a finding containing want.
func Mutant[T any](name string, in T, want string) Case[T] {
	return Case[T]{Name: name, Input: in, Want: want}
}

// Calibrate runs check over every case. It requires at least one clean case and
// one mutant (a calibration with only one polarity proves nothing), a clean case
// to yield no finding, and a mutant to yield a finding containing its Want.
func Calibrate[T any](t *testing.T, check func(T) []string, cases ...Case[T]) {
	t.Helper()
	var clean, mutants int
	for _, c := range cases {
		if c.Want == "" {
			clean++
		} else {
			mutants++
		}
	}
	if clean == 0 || mutants == 0 {
		t.Fatalf("calibration needs at least one clean case and one mutant, got %d clean, %d mutant", clean, mutants)
	}
	for _, c := range cases {
		got := check(c.Input)
		switch {
		case c.Want == "" && len(got) > 0:
			t.Errorf("clean case %q: guard reported %q", c.Name, got)
		case c.Want != "" && len(got) == 0:
			t.Errorf("mutant %q SURVIVED: guard reported nothing, want a finding containing %q", c.Name, c.Want)
		case c.Want != "" && !strings.Contains(strings.Join(got, "\n"), c.Want):
			t.Errorf("mutant %q: guard reported %q, want a finding containing %q", c.Name, got, c.Want)
		}
	}
}
