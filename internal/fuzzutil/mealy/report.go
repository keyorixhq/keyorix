package mealy

import (
	"fmt"
	"io"
	"strings"
	"time"
)

// Verdict is how a reviewer classified a difference.
type Verdict string

// Verdicts used in reports.
const (
	VerdictExplain   Verdict = "explain (intended, update the model)"
	VerdictCandidate Verdict = "candidate finding"
)

// Triage maps a difference to a verdict and a one-line note; a nil Triage
// marks every difference as an unreviewed candidate finding.
type Triage func(d Difference) (Verdict, string)

// WriteDiff writes the learned machine and its differences from intended in a
// fixed order. It writes nothing that depends on timing or on map iteration,
// so for a fixed seed and a deterministic system the bytes are identical
// across runs; costs go through WriteStats separately.
func WriteDiff(w io.Writer, res *Result, intended *Machine, diffs []Difference, triage Triage) error {
	var b strings.Builder
	h := res.Hypothesis
	inputs := intended.Inputs
	fmt.Fprintf(&b, "learned states: %d, intended states: %d, inputs: %d\n", h.NumStates(), intended.NumStates(), len(inputs))
	fmt.Fprintf(&b, "complete: %v", res.Complete)
	if res.StopReason != "" {
		fmt.Fprintf(&b, " (%s)", res.StopReason)
	}
	fmt.Fprintf(&b, "\nequivalence rounds: %d, suffixes: %d\n", res.Rounds, res.Suffixes)
	if nd := res.Nondet; nd != nil {
		fmt.Fprintf(&b, "\nNONDETERMINISM on: %s\n", Words(inputs, nd.Word))
		for _, ob := range nd.Observed {
			fmt.Fprintf(&b, "  %dx %s\n", ob.Count, strings.Join(ob.Outputs, " | "))
		}
	}

	b.WriteString("\n## Learned machine\n")
	for s := range h.NumStates() {
		acc := []int{}
		if s < len(res.Access) {
			acc = res.Access[s]
		}
		_, intendedAt := intended.Run(acc)
		fmt.Fprintf(&b, "%s  access: %s  (intended model is in %s)\n", h.StateName(s), Words(inputs, acc), intended.StateName(intendedAt))
		for a, in := range inputs {
			fmt.Fprintf(&b, "  %-16s -> %-4s %s\n", in, h.StateName(h.Next[s][a]), h.Out[s][a])
		}
	}

	fmt.Fprintf(&b, "\n## Differences: %d\n", len(diffs))
	for i, d := range diffs {
		verdict, note := VerdictCandidate, "unreviewed"
		if triage != nil {
			verdict, note = triage(d)
		}
		fmt.Fprintf(&b, "\n%d. %s  [%s]\n", i+1, d.Kind, verdict)
		fmt.Fprintf(&b, "   replay:   %s\n", Words(inputs, d.Word))
		fmt.Fprintf(&b, "   learned:  %s (from %s)\n", d.Learned, d.LearnedState)
		fmt.Fprintf(&b, "   intended: %s (from %s)\n", d.Intended, d.IntendedState)
		if d.Count > 1 {
			fmt.Fprintf(&b, "   seen from %d reachable state pairs\n", d.Count)
		}
		if d.Source != "" {
			fmt.Fprintf(&b, "   source:   %s\n", d.Source)
		}
		fmt.Fprintf(&b, "   note:     %s\n", note)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// WriteStats writes the run cost. It is kept apart from WriteDiff because
// timings vary between runs.
func WriteStats(w io.Writer, s Stats) error {
	per := "n/a"
	if s.Queries > 0 {
		per = (s.QueryTime / time.Duration(s.Queries)).String()
	}
	perSym := "n/a"
	if s.Symbols > 0 {
		perSym = (s.QueryTime / time.Duration(s.Symbols)).String()
	}
	_, err := fmt.Fprintf(w, "executed queries: %d (rechecks %d), symbols: %d, cache hits: %d\ntime in queries: %s, per query: %s, per symbol: %s\n",
		s.Queries, s.Rechecks, s.Symbols, s.CacheHits, s.QueryTime, per, perSym)
	return err
}
