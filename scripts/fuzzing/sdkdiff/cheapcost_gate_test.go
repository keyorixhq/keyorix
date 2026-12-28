//go:build !race

// Not built with the race detector: hashing at cost 12 there takes minutes (442 s for
// this file against 22 s without it), and what is compared, the verdict at two costs,
// has nothing to do with races. The quick CI tier runs it without the detector.

package sdkdiff

import (
	"fmt"
	"math/rand"
	"slices"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/keyorixhq/keyorix/internal/core"
)

// gateInputs is every FuzzSequence seed plus a deterministic generated set.
func gateInputs() [][]byte {
	var in [][]byte
	for flow := range flowsCount {
		in = append(in, []byte{byte(flow), 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 0, 0})
		in = append(in, []byte{byte(flow), 1, 1, 1, 1, 1, 2, 0, 0, 1, 0, 1, 1})
	}
	in = append(in, []byte{})
	rng := rand.New(rand.NewSource(20261227)) // #nosec G404 -- fixed test input set
	for range 2 {
		b := make([]byte, 13)
		rng.Read(b)
		in = append(in, b)
	}
	return in
}

// verdicts runs every input through the raw leg at the given bcrypt cost, in the
// given order, and returns the verdict of each keyed by input: the problems the
// fuzz target would report and the normalised raw observation against the
// control. Order-independence is part of what is compared.
func verdicts(t *testing.T, cost int, reversed bool) map[string]string {
	t.Helper()
	prev := core.PasswordHashCost()
	core.SetBcryptCostForTesting(cost)
	defer core.SetBcryptCostForTesting(prev)

	spec := loadSpec(t)
	raw, sdkLegs := allLegs(t)
	in := gateInputs()
	if reversed {
		slices.Reverse(in)
	}
	got := map[string]string{}
	for _, b := range in {
		seq, err := Generate(spec, FromBytes(b))
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		o := differential(t, spec, seq, raw, sdkLegs)
		got[fmt.Sprintf("%x", b)] = fmt.Sprintf("flow=%s ran=%v problems=%v", seq.Flow, o.Ran, o.Problems())
	}
	return got
}

// verdictDiffs lists the inputs whose verdict differs between two runs.
func verdictDiffs(old, got map[string]string) []string {
	var out []string
	if len(got) != len(old) {
		out = append(out, fmt.Sprintf("%d verdicts, reference %d", len(got), len(old)))
	}
	for k, v := range old {
		if got[k] != v {
			out = append(out, fmt.Sprintf("input %s: %q, reference %q", k, got[k], v))
		}
	}
	return out
}

// TestCheapBcryptCostKeepsEveryVerdict runs every seed and a generated set at the
// production cost 12 (the old set-up, once, shared) and at the cheap cost, forward
// and reversed, and requires identical verdicts. The cost-12 reference is the
// expensive part, so it runs once. The planted-difference proof that needs no SDK
// checkout is TestVerdictComparisonReportsADifference; the SDK-backed ones are
// TestPlantedFieldRenameIsReported and TestPlantedDroppedScopeIsReported.
func TestCheapBcryptCostKeepsEveryVerdict(t *testing.T) {
	old := verdicts(t, 12, false)
	for name, got := range map[string]map[string]string{
		"cheap forward":  verdicts(t, bcrypt.MinCost, false),
		"cheap reversed": verdicts(t, bcrypt.MinCost, true),
	} {
		for _, d := range verdictDiffs(old, got) {
			t.Errorf("%s: %s", name, d)
		}
	}
	t.Logf("%d inputs compared (old set-up, cheap forward, cheap reversed)", len(old))
}

// TestVerdictComparisonReportsADifference: the comparison used by the gate turns
// red on a planted change of one verdict and stays quiet on an identical copy.
func TestVerdictComparisonReportsADifference(t *testing.T) {
	ref := map[string]string{"00": "flow=a ran=[raw] problems=[]", "01": "flow=b ran=[raw] problems=[]"}
	same := map[string]string{"00": ref["00"], "01": ref["01"]}
	if d := verdictDiffs(ref, same); len(d) != 0 {
		t.Fatalf("identical verdicts reported as different: %v", d)
	}
	planted := map[string]string{"00": ref["00"], "01": "flow=b ran=[raw] problems=[leak]"}
	if d := verdictDiffs(ref, planted); len(d) != 1 {
		t.Fatalf("planted verdict change not reported exactly once: %v", d)
	}
}
