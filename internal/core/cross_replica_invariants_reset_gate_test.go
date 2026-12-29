package core

import (
	"fmt"
	"math/rand"
	"slices"
	"testing"
)

// The G4 reset gates (FUZZ-DECAY-1). FuzzCrossReplicaInvariants reuses one
// world across inputs and puts it back with a catalog-derived snapshot restore
// (g4ResetIteration) instead of a hand list. These gates hold that restore to
// "indistinguishable from a world built from scratch": same verdict and same
// trace (row count and largest id of every table) for every input, run in a
// restored world forwards and then in reverse order, so the carryover in each
// direction is exercised. A table left out of the restore must turn the gate
// red.

// g4GateCorpus is the registered fix seeds, the empty program, sweep programs
// that run every op kind in turn (random misc bytes), and a few fully random
// programs. Each input costs one world built from scratch, so the spread is
// kept small: the package's Postgres CI job runs it on every change.
func g4GateCorpus() [][]byte {
	corpus := [][]byte{{}}
	for _, s := range g4FuzzSeedPrograms {
		corpus = append(corpus, s.program)
	}
	seeds := len(corpus)
	rng := rand.New(rand.NewSource(20261228))
	for kind := 0; kind < g4NumOpKinds; {
		in := make([]byte, 4*g4MaxPairs)
		rng.Read(in)
		for i := 0; i < len(in); i += 2 {
			in[i] = byte(kind % g4NumOpKinds)
			kind++
		}
		corpus = append(corpus, in)
	}
	for range 4 {
		in := make([]byte, 4*g4MaxPairs)
		rng.Read(in)
		corpus = append(corpus, in)
	}
	return thinGateCorpus(corpus, seeds)
}

// g4GateRun runs one input the way the fuzz target does, but with the two ops
// of a pair in sequence (A then B) instead of racing, so a verdict depends on
// the world and the input only. It returns the first violation (or "ok") and
// the trace of the state the input left behind.
func g4GateRun(t *testing.T, w *g4World, program []byte) string {
	t.Helper()
	if _, err := g4Reset(w); err != nil {
		return "reset: " + err.Error()
	}
	verdict := "ok"
	for _, pair := range decodeG4Pairs(program) {
		g4RunOp(t, w, w.c0, pair[0])
		g4RunOp(t, w, w.c1, pair[1])
		if v := g4FindViolation(t, w); v != "" {
			verdict = v
			break
		}
	}
	return verdict + " || " + pgWorldTrace(t, w.setupDB)
}

func g4GateFresh(t *testing.T, corpus [][]byte) []string {
	t.Helper()
	out := make([]string, len(corpus))
	for i, in := range corpus {
		// A subtest per world, so its cleanup closes the pools and drops the
		// schema before the next one is built.
		t.Run(fmt.Sprintf("fresh-%d", i), func(t *testing.T) {
			out[i] = g4GateRun(t, buildG4World(t), in)
		})
	}
	return out
}

// g4GateRestored runs corpus forwards and then backwards in one world and
// returns the verdicts in corpus order for each direction.
func g4GateRestored(t *testing.T, w *g4World, corpus [][]byte) (fwd, rev []string) {
	t.Helper()
	fwd = make([]string, len(corpus))
	rev = make([]string, len(corpus))
	for i, in := range corpus {
		fwd[i] = g4GateRun(t, w, in)
	}
	for i := len(corpus) - 1; i >= 0; i-- {
		rev[i] = g4GateRun(t, w, corpus[i])
	}
	return fwd, rev
}

func TestG4ResetEquivalentToFreshWorld(t *testing.T) {
	corpus := g4GateCorpus()
	w := buildG4World(t)
	fwd, rev := g4GateRestored(t, w, corpus)
	fresh := g4GateFresh(t, corpus)
	for name, got := range map[string][]string{"forwards": fwd, "reverse": rev} {
		for _, i := range resetGateDiffs(fresh, got) {
			t.Errorf("input %d (%x), restored world %s:\n fresh:    %s\n restored: %s", i, corpus[i], name, fresh[i], got[i])
		}
	}
	if _, err := w.snap.Restore(); err != nil {
		t.Fatal(err)
	}
	if left, err := w.snap.Diff(); err != nil || len(left) > 0 {
		t.Fatalf("a restore must leave no table differing from the snapshot: %v %v", left, err)
	}
}

// TestG4ResetPlantedLeakTurnsGateRed leaves audit_events out of the restore,
// the table whose growth made the target slow down, and requires the
// comparison above to see it.
func TestG4ResetPlantedLeakTurnsGateRed(t *testing.T) {
	corpus := g4GateCorpus()[:3]
	w := buildG4World(t)
	if !slices.Contains(w.snap.Tables(), "audit_events") {
		t.Fatal("snapshot does not cover audit_events")
	}
	w.snap.LeaveOutForTest("audit_events")
	fwd, rev := g4GateRestored(t, w, corpus)
	fresh := g4GateFresh(t, corpus)
	if len(resetGateDiffs(fresh, fwd))+len(resetGateDiffs(fresh, rev)) == 0 {
		t.Fatal("a restore that leaves audit_events behind went unnoticed by the equivalence gate")
	}
}
