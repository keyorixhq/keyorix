package http

// ADR-TEMPORAL-1 item 4: the claim table against the learner's intended
// model (auth_fsm_intended_test.go). Each claim whose word uses only the
// learner's alphabet is run through intendedAuthFSM and its expectation held
// against the model's predicted output on the last step. The verdicts are
// pinned in docs/fuzzing/adr-temporal-crosscheck.tsv: a new contradiction,
// or a pinned verdict that no longer comes out, fails the test. The intended
// transitions no claim word passes through are logged by source: those are
// the parts of the model no ADR sentence in the table backs.

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/mealy"
)

const adrCrosscheckFile = "../../docs/fuzzing/adr-temporal-crosscheck.tsv"

const (
	adrAgree       = "agree"
	adrContradicts = "contradicts"
	adrNotCovered  = "not-covered"
)

// adrCrossVerdict compares one claim with the intended model. The model has
// no HTTP status codes, so code= terms are not compared; a claim with only
// code= terms is not covered.
func adrCrossVerdict(m *mealy.Machine, c adrClaim) (verdict, note string, traversed [][2]int) {
	word, err := mealy.ParseWord(m.Inputs, c.sequence)
	if err != nil {
		return adrNotCovered, "uses symbols outside the learner's alphabet", nil
	}
	var terms []string
	for t := range strings.SplitSeq(c.expected, ",") {
		if !strings.HasPrefix(t, "code=") {
			terms = append(terms, t)
		}
	}
	if len(terms) == 0 {
		return adrNotCovered, "expects only a status code; the model has none", nil
	}
	state := 0
	for _, a := range word {
		traversed = append(traversed, [2]int{state, a})
		state = m.Next[state][a]
	}
	outs, _ := m.Run(word)
	last := traversed[len(traversed)-1]
	src := m.Source[last[0]][last[1]]
	if err := adrCheck(strings.Join(terms, ","), outs[len(outs)-1], 0); err != nil {
		return adrContradicts, fmt.Sprintf("model %v (source: %s)", err, src), traversed
	}
	return adrAgree, src, traversed
}

func TestADRTemporal_CrosscheckIntendedModel(t *testing.T) {
	m := intendedAuthFSM()
	pinned := map[string]string{}
	for _, f := range readADRTemporalTSV(t, adrCrosscheckFile, 3) {
		pinned[f[0]] = f[1]
	}
	seen := map[[2]int]bool{}
	counts := map[string]int{}
	for _, c := range loadADRClaims(t) {
		if !c.adrExpressible() {
			continue
		}
		v, note, tr := adrCrossVerdict(m, c)
		counts[v]++
		for _, e := range tr {
			seen[e] = true
		}
		t.Logf("%s %s: %s", c.id, v, note)
		want, ok := pinned[c.id]
		switch {
		case !ok && v == adrContradicts:
			t.Errorf("%s: new contradiction with the intended model: %s", c.id, note)
		case !ok:
			t.Errorf("%s: no pinned verdict; add %q to %s", c.id, c.id+"\t"+v+"\t...", adrCrosscheckFile)
		case want != v:
			t.Errorf("%s: pinned %s, now %s (%s): update the pin after reading why", c.id, want, v, note)
		}
		delete(pinned, c.id)
	}
	for _, id := range slices.Sorted(maps.Keys(pinned)) {
		t.Errorf("%s: pinned but not an expressible claim", id)
	}
	t.Logf("claims vs intended model: %v", counts)

	// Intended transitions no claim word passes through, grouped by source.
	unbacked := map[string]int{}
	total := 0
	for s := range m.Next {
		for a := range m.Inputs {
			total++
			if !seen[[2]int{s, a}] {
				src, _, _ := strings.Cut(m.Source[s][a], ":")
				unbacked[src]++
			}
		}
	}
	t.Logf("intended transitions: %d, passed by a claim word: %d", total, len(seen))
	for _, src := range slices.Sorted(maps.Keys(unbacked)) {
		t.Logf("  not passed by any claim: %4d from %s", unbacked[src], src)
	}
}
